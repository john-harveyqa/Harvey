// Detector re-run (design §2.3). A fix is not green until the detector that found the problem no
// longer fires. This resolves a Finding's taxonomy to a runnable detector and re-runs it SCOPED to the
// fixed file, so an unrelated instance of the same class elsewhere in the target does not keep the fix
// red forever. Three resolver families: the in-process engines of src/fix/rerun-engines.ts (the M5/M7/M9
// AST engines plus the M5/M6/M8 and replayed M1 producers of the mechanical registry, each re-run only for
// the taxonomies it can actually emit — #1482, GitLab #1493); the harvey-* semgrep
// rules (since #1012), which cover the §8 in-scope M1 classes (open redirect, verbose error, SQLi, …)
// and are replayed by running the rule directory against the one fixed file; and — since #1368 — the
// `p/*` registry-pack rules, replayed the same way but requiring a live semgrep run (the registry
// fetch every real engagement scan already performs, src/scan/semgrep.ts's runSemgrep).
//
// Two honesty rules from CLAUDE.md's coverage doctrine are load-bearing here:
//   • detectorBefore is carried VERBATIM from the original scan (§2.4), never re-derived.
//   • a taxonomy with no resolver — or an external engine that isn't available — is reported `notRun`,
//     which computeGreen treats as not-green. An unrun detector is never a clean detector. That is
//     why the semgrep paths distinguish "the rule ran and matched nothing" from "semgrep was absent,
//     the file was unreadable, the source did not parse, or (registry-pack only) the network fetch
//     failed": only the first is a clean detector.

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { isAbsolute, join, relative, resolve } from "node:path";
import type { Finding } from "../findings.js";
import { loadValidatedSemgrepRegistryInput, materializeSemgrepRegistryExecution, type ValidatedSemgrepRegistryInput } from "../semgrep-registry-input.js";
import ts from "typescript";
import { buildImportGraphFromSources } from "../detectors/app-router.js";
import { parseFresh, type SourceInput } from "../detectors/common.js";
import { isGeneratedSource, loadSources, NON_PRODUCT, SOURCE_FILE } from "../detectors/load-sources.js";
import { pythonCode, pythonLexicalProblem } from "../detectors/m8-vacuous-assertion.js";
import { compilerCheck } from "./syntax-checkers.js";
import { delimiterProblem, maskLiterals } from "../scan/brace-scan.js";
import { harveyRuleIds, partitionGuardTokenSuppressed, runRegistrySnapshotOnFile, runSemgrepOnFile } from "../scan/semgrep.js";
import { MechanicalScanContext } from "../scan/mechanical-context.js";
import { isStackOverflow } from "../json-nesting.js";
import type { MechanicalDetectorDefinition } from "../scan/mechanical-detector-registry.js";
import { fileOfLocation } from "./produce-plan.js";
import { heldCredentials, redactSecrets } from "../secret-redact.js";
import { heldSpellings, NOTHING_REMOVED, redactTerminalText } from "../terminal-controls.js";
import { PRODUCER_GATES, globMatch, PRODUCER_DISCLOSURE_TAXONOMIES, PRODUCER_UNEXAMINED, rerunOwner, type AstEngine } from "./rerun-engines.js";
import type { DetectorRun, RegistryReplayReceipt, RegistryReplaySide, RegistryReplaySideStatus } from "./verify.js";

// A semgrep finding's taxonomy IS its check_id, and semgrep derives that id from how the rules were
// loaded: a `--config <dir>` run prefixes the rule's own id with the config path
// (`src.scan.rules.semgrep.harvey-open-redirect`). Strip to the last segment so the same finding
// resolves whichever way the scan loaded the rules. Cached: the id set is read off the rule files,
// and resolvesToDetector is called per finding.
let ruleIds: Set<string> | undefined;
function harveyRuleOf(taxonomy: string): string | undefined {
  const id = taxonomy.trim().split(".").pop() ?? "";
  return (ruleIds ??= harveyRuleIds()).has(id) ? id : undefined;
}

// #1368: a registry-pack rule's check_id carries no config-path prefix (it's fetched by name, not
// loaded from a local dir), so it is always a dotted, multi-segment id like
// "javascript.browser.security.open-redirect.js-open-redirect" — never the bare or
// "…semgrep.harvey-*"-suffixed shape a harvey-* rule id takes. This is a SHAPE check only — confirming
// existence needs a live run, which is what this path is FOR; rerunRegistryPack below resolves the
// ambiguity by checking the taxonomy against `--time`'s actual rule-id list.
const REGISTRY_RULE_SHAPE = /^[a-z][\w-]*(?:\.[a-z][\w-]*){2,}$/;
function looksLikeRegistryRule(taxonomy: string): boolean {
  return REGISTRY_RULE_SHAPE.test(taxonomy) && harveyRuleOf(taxonomy) === undefined;
}

// A taxonomy has a resolver if an in-process engine or replayable registry producer OWNS it (#1482:
// owns means can emit it, not shares a module prefix), it names a harvey-* semgrep rule that still
// exists in the rule directory, or it has the shape of a registry-pack rule id (#1368), whose
// existence can only be confirmed live. Whether the semgrep BINARY/network is available is a
// separate question, answered at re-run time as notRun — an engagement machine without semgrep, or
// without network for the registry-pack path, must not silently downgrade to "clean".
export function resolvesToDetector(taxonomy: string): boolean {
  const owner = rerunOwner({ taxonomy, category: "" });
  if (owner.kind === "engine" || owner.kind === "producer") return true;
  return owner.kind === "unowned" && (harveyRuleOf(taxonomy) !== undefined || looksLikeRegistryRule(taxonomy));
}

// GitLab #1620 ruling (c) is not yet applied to the two Semgrep replays (GitLab #1953): they read one
// file, so a clean verdict says so in the row the client reads instead of implying the tree was checked.
// 424-S2-1: a re-run's reasons reach the client handoff, and targetDir is Harvey's clone in the operator's temporary folder,
// so a reason names a file by its path in the checkout and the checkout as "the checkout", never by a local path.
const shownFile = (file: string, targetDir: string): string => {
  if (!isAbsolute(file)) return file;
  const inside = relative(resolve(targetDir), resolve(file));
  return inside !== "" && !inside.startsWith("..") && !isAbsolute(inside) ? inside : "(a path outside the checkout)";
};

const fileScopedBound = (file: string): string =>
  `this replay reads only ${file}, so the same defect moved to another file would also read clean here (GitLab #1953)`;

// #1012: replay one harvey-* semgrep rule against the finding's own file in the fixed worktree. The
// rule is matched by id (not by the config-path-prefixed check_id), and the location filter is the
// file, so an instance of the same rule elsewhere in the target does not keep this fix red — the
// same scoping the AST path uses.
async function rerunSemgrep(finding: Finding, ruleId: string, targetDir: string): Promise<DetectorRun> {
  const notRun = (reason: string): DetectorRun => ({ detectorId: finding.taxonomy, fired: false, output: "", notRun: reason });
  const file = fileOfLocation(finding.location);
  const abs = isAbsolute(file) ? file : join(targetDir, file);
  if (!existsSync(abs)) return notRun(`semgrep rule ${ruleId} could not be re-run: ${shownFile(file, targetDir)} does not exist in the checkout`);

  const { result, failure } = await runSemgrepOnFile(abs, targetDir);
  if (failure !== undefined) return notRun(`semgrep rule ${ruleId} could not be re-run: ${failure}`);

  // #1093: harvey-route-noauth/harvey-authed-no-role-check now match unconditionally in the YAML
  // (their guard/role-check clause moved into partitionGuardTokenSuppressed) — without re-applying
  // it here, a fix that added a real guard call would still read as "still firing".
  const { reported } = partitionGuardTokenSuppressed(result);
  const hits = reported.filter((r) => (r.check_id.split(".").pop() ?? "") === ruleId);
  return {
    detectorId: finding.taxonomy,
    fired: hits.length > 0,
    output: hits.length
      ? `${ruleId} still firing at ${hits.map((h) => `${file}${h.start?.line ? `:${h.start.line}` : ""}`).join(", ")}`
      : `${ruleId} clean at ${file} (${fileScopedBound(file)})`,
  };
}

// #1365: a registry rule is fetched by name, and an unchanged rule id does not prove unchanged rule
// bytes. A no-hit after-state is attributable to the fix only when BOTH states run the same rule
// bytes on the same semgrep: the original scan's validated snapshot, replayed on the pre-fix baseline
// (where it must reproduce the finding) and on the fixed tree. Without that binding the replay is
// notRun, never a live-fetch clean. `unavailable` carries why a supplied snapshot was not admitted.
export type RegistryReplay =
  | { snapshot: ValidatedSemgrepRegistryInput; baselineDir: string }
  | { unavailable: string };

type ReplayRow = Pick<Finding, "taxonomy" | "location" | "evidence">;

interface RerunOptions {
  registry?: RegistryReplay;
  replay?: ProducerReplay;
  /** Every finding delivered alongside this one (the gate's whole input). Absent, only this finding. */
  delivered?: readonly ReplayRow[];
}

const isDisclosureRow = (producerId: string, f: Finding): boolean =>
  f.category === "Coverage" || f.taxonomy.startsWith("Coverage — ") || (PRODUCER_DISCLOSURE_TAXONOMIES[producerId] ?? []).some((p) => globMatch(p, f.taxonomy));

// What a row says about the defect, without where it sits: its own file path and line references are
// removed, so the same defect reads the same in the file it moved to.
function evidenceKey(row: ReplayRow): string {
  return (row.evidence ?? "").split(fileOfLocation(row.location)).join("")
    .replace(/:\d+(?::\d+)?\b/g, "").replace(/\blines? \d+(?:\s*[-–]\s*\d+)?/gi, "").replace(/\s+/g, " ").trim();
}

// GitLab #1620, operator ruling (c) of 2026-10-31: a replay is judged against the whole producer
// output, not only the finding's own file. For M1 (the producers GitLab #1493 replays) any row of the
// finding's taxonomy counts; for every other module only a row whose evidence matches the delivered
// one does, so a new, different instance of the class elsewhere does not withhold the close. A file
// that now carries more such rows than were delivered there may hold the defect, moved (a route split
// in two, a helper extracted, a module renamed), so the row is not scored fixed. Counting per file
// keeps a close possible where the other rows are the delivered ones still open, and catches a defect
// moved into a file that already had one.
function possibleMoves(findings: readonly ReplayRow[], finding: Finding, file: string, delivered: readonly ReplayRow[], anyInstance: boolean): string[] {
  const key = evidenceKey(finding);
  if (!anyInstance && key === "") return [];
  const same = (row: ReplayRow): boolean => row.taxonomy === finding.taxonomy && (anyInstance || evidenceKey(row) === key);
  const perFile = (rows: readonly ReplayRow[]): Map<string, number> => {
    const counts = new Map<string, number>();
    for (const row of rows) {
      const at = fileOfLocation(row.location);
      if (at !== file && same(row)) counts.set(at, (counts.get(at) ?? 0) + 1);
    }
    return counts;
  };
  const before = perFile(delivered);
  return [...perFile(findings)].filter(([at, n]) => n > (before.get(at) ?? 0)).map(([at, n]) => `${at} (${n} now, ${before.get(at) ?? 0} delivered)`).sort();
}

function movedReason(finding: Finding, file: string, scope: string, moved: readonly string[], anyInstance: boolean): string {
  const what = anyInstance ? "this class" : "this class with the same evidence";
  return `${finding.taxonomy} cannot be scored fixed: it no longer fires at ${file}, but ${scope} now reports ${what} at ${moved.join(", ")}, which can be the same defect moved to another file; the ticket stays open until a re-audit`;
}

// #1365: registry-pack findings are re-verified only against the ORIGINAL scan's rule-pack bytes
// (the snapshot run-audit/quick-scan were given via --semgrep-registry-dir/--semgrep-registry-identity)
// replayed on the pre-fix --baseline checkout and on --target alike. Every way the binding can fail
// becomes a stated reason on each registry row, never a live-fetch verdict.
export function registryReplayFromFlags(dir: string | undefined, identity: string | undefined, baseline: string | undefined): RegistryReplay | undefined {
  if (dir === undefined && identity === undefined && baseline === undefined) return undefined;
  if (!dir || !identity || !baseline) {
    return { unavailable: "registry-rule verification needs --semgrep-registry-dir, --semgrep-registry-identity and --baseline together; only some were supplied" };
  }
  let snapshot: ValidatedSemgrepRegistryInput;
  try {
    snapshot = loadValidatedSemgrepRegistryInput(dir);
  } catch (error) {
    return { unavailable: `the supplied Semgrep rule-pack snapshot could not be admitted: ${error instanceof Error ? error.message : String(error)}` };
  }
  if (snapshot.identity !== identity) {
    return { unavailable: `the supplied Semgrep rule-pack snapshot is sha256:${snapshot.identity}, not the recorded sha256:${identity}` };
  }
  return { snapshot, baselineDir: resolve(baseline) };
}

const lineOf = (h: { start?: { line?: number } }): number | undefined => h.start?.line;

// Every replayed side yields a side record — a failed one included — so a failure is kept as a
// receipt (status, semgrep's message, its native envelope, the file digest), never only as prose.
async function replaySide(abs: string, root: string, configs: readonly string[], ruleId: string, label: string): Promise<{ side: RegistryReplaySide; failure?: string; version: string }> {
  const run = await runRegistrySnapshotOnFile(abs, root, configs);
  const hits = (run.result.results ?? []).filter((r) => r.check_id === ruleId || r.check_id.endsWith(`.${ruleId}`));
  const side = (status: RegistryReplaySideStatus, failure?: string): RegistryReplaySide => ({
    file: relative(root, abs),
    sha256: createHash("sha256").update(readFileSync(abs)).digest("hex"),
    status,
    ...(failure !== undefined ? { failure } : {}),
    hitLines: hits.map((h) => lineOf(h) ?? 0),
    native: run.result,
  });
  if (run.failure !== undefined) {
    return { failure: `${label}: ${run.failure}`, version: run.semgrepVersion, side: side(run.failureKind ?? "semgrep-run-incomplete", run.failure) };
  }
  if (!run.snapshotRuleIds.has(ruleId)) {
    const failure = `the original rule-pack snapshot does not define ${ruleId}`;
    return { failure, version: run.semgrepVersion, side: side("rule-not-in-snapshot", failure) };
  }
  return { version: run.semgrepVersion, side: side("scanned") };
}

async function rerunRegistryPack(finding: Finding, targetDir: string, replay: RegistryReplay | undefined): Promise<DetectorRun> {
  const notRun = (reason: string, receipt?: RegistryReplayReceipt): DetectorRun =>
    ({ detectorId: finding.taxonomy, fired: false, output: "", notRun: `registry-pack rule ${finding.taxonomy} could not be re-verified: ${reason}`, ...(receipt ? { receipt } : {}) });
  if (replay === undefined) {
    return notRun("the original scan's Semgrep rule-pack snapshot and a pre-fix baseline were not supplied. A live p/* fetch may not be the rule bytes that produced this finding, so a no-hit could reflect an upstream rule change rather than the fix");
  }
  if ("unavailable" in replay) return notRun(replay.unavailable);
  const file = fileOfLocation(finding.location);
  if (isAbsolute(file)) return notRun(`${shownFile(file, targetDir)} is not a target-relative location`);
  const after = join(targetDir, file);
  const before = join(replay.baselineDir, file);
  if (!existsSync(after)) return notRun(`${file} does not exist in the checkout`);
  if (!existsSync(before)) return notRun(`${file} does not exist in the pre-fix baseline`);

  let execution: { files: readonly string[]; cleanup: () => void };
  try {
    execution = materializeSemgrepRegistryExecution(replay.snapshot);
  } catch (error) {
    return notRun(`the original rule-pack snapshot failed validation: ${error instanceof Error ? error.message : String(error)}`);
  }
  try {
    const [b, a] = await Promise.all([
      replaySide(before, replay.baselineDir, execution.files, finding.taxonomy, "pre-fix baseline"),
      replaySide(after, targetDir, execution.files, finding.taxonomy, "fixed tree"),
    ]);
    const semgrepVersion = b.version !== "unknown" ? b.version : a.version;
    const receipt: RegistryReplayReceipt = { snapshotIdentity: replay.snapshot.identity, semgrepVersion, before: b.side, after: a.side };
    if (b.failure !== undefined) return notRun(b.failure, receipt);
    if (a.failure !== undefined) return notRun(a.failure, receipt);
    if (b.version !== a.version) return notRun(`semgrep changed between the two sides (${b.version} vs ${a.version})`, receipt);
    if (b.side.hitLines.length === 0) {
      return notRun(`the original rule-pack snapshot (sha256:${replay.snapshot.identity}) does not reproduce the finding on the pre-fix baseline ${file}, so its rule bytes are not shown to be the ones that produced it`, receipt);
    }
    const where = (lines: number[]) => lines.map((l) => `${file}${l ? `:${l}` : ""}`).join(", ");
    const bound = `rule bytes sha256:${replay.snapshot.identity}, ${a.version}; before fired at ${where(b.side.hitLines)}`;
    return {
      detectorId: finding.taxonomy,
      fired: a.side.hitLines.length > 0,
      output: a.side.hitLines.length
        ? `${finding.taxonomy} still firing at ${where(a.side.hitLines)} (${bound})`
        : `${finding.taxonomy} clean at ${file} (${bound}; ${fileScopedBound(file)})`,
      receipt,
    };
  } finally {
    execution.cleanup();
  }
}

// §2.4: the before-state goes verbatim into the PR body — it is the finding the scan already produced,
// not a re-derivation. fired is true by construction (the scan fired to produce the finding).
export function detectorBefore(finding: Finding): DetectorRun {
  return { detectorId: finding.taxonomy, fired: true, output: finding.evidence };
}

// What one producer replay judged: its findings, the files it actually examined, and the files in
// that set it swallowed a failure on (see PRODUCER_UNEXAMINED).
interface ProducerRun {
  findings: Finding[];
  selected: readonly SourceInput[];
  examined: ReadonlySet<string>;
  /** The selected files an import can be followed to: the context's product JS/TS sources, where the import graph lives. */
  reads: ReadonlySet<string>;
  unexamined: ReadonlyMap<string, string>;
}

// #1482: replays the mechanical-registry producers (type escape, exception flow, hardcoded
// deployment, unused CSS, polyglot, …) over ONE shared MechanicalScanContext of the fixed checkout,
// each producer at most once however many findings it owns. A gate run creates one and disposes it;
// a lone rerunDetector call makes its own.
export class ProducerReplay {
  readonly #targetDir: string;
  #context?: MechanicalScanContext;
  readonly #runs = new Map<string, ProducerRun>();
  // One checker process per file, not per finding: several findings routinely share a file (#1621).
  readonly syntaxVerdicts = new Map<string, SyntaxVerdict>();

  constructor(targetDir: string) {
    this.#targetDir = targetDir;
  }

  run(producer: MechanicalDetectorDefinition): ProducerRun {
    const cached = this.#runs.get(producer.id);
    if (cached) return cached;
    const context = (this.#context ??= new MechanicalScanContext(this.#targetDir));
    // GitLab #2117: a replayed producer runs inside the context's producer scope, as in a scan, so one that asks for
    // the target root is refused here too.
    const scoped = <T>(run: () => T): T => context.asProducer(producer.id, false, run);
    const run = context.withAstCache((): ProducerRun => {
      const selected = scoped(() => producer.applicableFiles.select(context));
      const followable = new Set(context.sourceFiles.map((f) => f.path));
      const reads = new Set(selected.map((f) => f.path).filter((path) => followable.has(path)));
      let findings: Finding[];
      try {
        findings = scoped(() => producer.invoke(context, selected));
      } catch (error) {
        // GitLab !324 324-R1-1: a walk that overflowed the call stack costs this producer only. It judged
        // none of its files, so each is unexamined and no finding of it can be scored fixed.
        if (!isStackOverflow(error)) throw error;
        const why = `producer ${producer.id} overflowed the call stack while walking its files on this run (GitLab #2020), so it judged none of them`;
        return { findings: [], selected, reads, examined: new Set<string>(), unexamined: new Map(selected.map((f) => [f.path, why] as const)) };
      }
      return { findings, selected, reads, examined: new Set(selected.map((f) => f.path)), unexamined: PRODUCER_UNEXAMINED[producer.id]?.(context, selected, findings) ?? new Map() };
    });
    this.#runs.set(producer.id, run);
    return run;
  }

  /**
   * The producer over other input files, sharing this run's context. With `rewritten`, the context's source list and
   * import graph hold those files in place of the ones on disk.
   */
  invoke(producer: MechanicalDetectorDefinition, files: readonly SourceInput[], rewritten?: ReadonlyMap<string, SourceInput>): Finding[] {
    const context = (this.#context ??= new MechanicalScanContext(this.#targetDir));
    return context.withAstCache(() => context.asProducer(producer.id, false, () => {
      if (rewritten === undefined) return producer.invoke(context, [...files]);
      const swap = (list: readonly SourceInput[]): SourceInput[] => list.map((f) => rewritten.get(f.path) ?? f);
      const view = Object.create(context, {
        sourceFiles: { value: swap(context.sourceFiles) },
        importGraph: { value: buildImportGraphFromSources(swap(context.envSourceFiles), [...context.pathAliases]) },
      }) as MechanicalScanContext;
      return producer.invoke(view, [...files]);
    }));
  }

  dispose(): void {
    this.#context?.dispose();
    this.#context = undefined;
    this.#runs.clear();
    this.syntaxVerdicts.clear();
  }
}

// GitLab #1496: the JS/TS parser does not throw on broken syntax, it recovers (one stray backtick
// turns the rest of a file into a template string), and the Python lexer the M8 classifier uses
// blanks everything after an unclosed quote. Either way the detector walks a partial or empty tree
// and reports nothing. Returns what the detector's own parser rejected, or undefined.
type SyntaxVerdict = { invalid: string } | { unconfirmed: string } | undefined;

function syntaxProblem(file: string, text: string, abs: string): SyntaxVerdict {
  if (SOURCE_FILE.test(file)) {
    const sf = parseFresh(file, text);
    const [first] = (sf as ts.SourceFile & { parseDiagnostics?: readonly ts.Diagnostic[] }).parseDiagnostics ?? [];
    if (first === undefined) return undefined;
    const line = first.start === undefined ? undefined : sf.getLineAndCharacterOfPosition(first.start).line + 1;
    return { invalid: `${line === undefined ? "" : `line ${line}: `}${ts.flattenDiagnosticMessageText(first.messageText, " ")}` };
  }
  const language = /\.go$/i.test(file) ? "go" : /\.rs$/i.test(file) ? "rust" : undefined;
  // The in-process delimiter scan is the fast pre-check; the language's own checker decides the rest (#1621).
  const quick = /\.py$/i.test(file)
    ? pythonLexicalProblem(text) ?? delimiterProblem(pythonCode(text))
    : language === undefined ? undefined : delimiterProblem(maskLiterals(text, language));
  if (quick !== undefined) return { invalid: quick };
  const checked = compilerCheck(file, abs);
  if (checked?.status === "invalid") return { invalid: checked.detail };
  return checked?.status === "unavailable" ? { unconfirmed: checked.detail } : undefined;
}

// "No finding at this file" is a clean verdict only for a file the detector actually looked at. An
// absent file, a file outside the set the detector examines (wrong target root, generated/minified,
// test or fixture), and a file the detector examined-then-could-not-parse all read as zero hits too —
// and scoring any of them `resolved` plans a ticket close for a defect nobody checked. Returns the
// client-legible reason the file was not examined, or undefined when it was.
function notExaminedReason(file: string, targetDir: string, examined: ReadonlySet<string>, unexamined: ReadonlyMap<string, string>, scope: string, verdicts?: Map<string, SyntaxVerdict>): string | undefined {
  const abs = isAbsolute(file) ? file : join(targetDir, file);
  if (!existsSync(abs)) return `${shownFile(file, targetDir)} does not exist in the checkout, so no detector could have examined it`;
  const swallowed = unexamined.get(file);
  if (swallowed !== undefined) return `${file} was not examined: ${swallowed}`;
  if (examined.has(file)) {
    let problem: SyntaxVerdict;
    if (verdicts?.has(abs)) problem = verdicts.get(abs);
    else {
      problem = syntaxProblem(file, readFileSync(abs, "utf8"), abs);
      verdicts?.set(abs, problem);
    }
    if (problem === undefined) return undefined;
    return "unconfirmed" in problem
      ? `${file} could not be confirmed to parse (${problem.unconfirmed}), so ${scope}'s silence is not evidence of a fix; an unconfirmed file is not a fixed file`
      : `${file} no longer parses (${problem.invalid}), so ${scope} read a partial or empty file and its silence is not evidence of a fix; an unparseable file is not a fixed file`;
  }
  let why = `${shownFile(file, targetDir)} is outside the files ${scope} examines in the checkout`;
  try {
    const text = readFileSync(abs, "utf8");
    if (isGeneratedSource(file, text)) why = `${file} was skipped as generated or minified source (a file that is mostly very long lines or named .min.js is not examined by ${scope})`;
    else if (NON_PRODUCT.test(file)) why = `${file} is a test, story or fixture file, which ${scope} does not examine`;
  } catch {
    why = `${shownFile(file, targetDir)} could not be read in the checkout`;
  }
  return `${why}; an unexamined file is not a fixed file`;
}

function didNotJudge(finding: Finding, by: string, file: string, why: readonly string[]): string {
  return `${finding.taxonomy} cannot be scored fixed: ${by} did not judge ${file} on this run (${why.join("; ")}); an unexamined file is not a fixed file`;
}

// Re-run the detector for `finding` against `targetDir` (the fixed worktree), scoped to the finding's
// own file. `sources` lets a caller that already walked the tree avoid a second read; absent, the tree
// is loaded here (product-code detectors, so test/story/fixture files are excluded — matching
// src/cli/static-detect.ts). A taxonomy with no resolver — or one whose producer is not re-run here —
// is reported notRun naming that producer (#1482), never clean.
export async function rerunDetector(finding: Finding, targetDir: string, sources?: SourceInput[], options: RerunOptions = {}): Promise<DetectorRun> {
  const unverifiable = (reason: string): DetectorRun => ({ detectorId: finding.taxonomy, fired: false, output: "", notRun: reason });
  const owner = rerunOwner(finding);
  if (owner.kind === "withheld") {
    return unverifiable(`${finding.taxonomy} cannot be scored fixed: producer ${owner.producer} is not re-run by fix-verify (${owner.why}); the ticket stays open until a re-audit`);
  }
  const file = fileOfLocation(finding.location);
  if (owner.kind === "producer") {
    const replay = options.replay ?? new ProducerReplay(targetDir);
    try {
      const { findings, selected, reads, examined, unexamined } = replay.run(owner.producer);
      const hits = findings.filter((f) => fileOfLocation(f.location) === file && f.taxonomy === finding.taxonomy);
      if (hits.length > 0) return { detectorId: finding.taxonomy, fired: true, output: `still firing at ${hits.map((h) => h.location).join(", ")}` };
      const m1 = owner.producer.module === "M1";
      if (m1) {
        // An M1 producer can turn a row into a disclosure instead of a finding (prisma-tenant-scope's
        // wrapper gate withholds every call site; mw-sole-authz leaves a route "not judged"), so a
        // disclosure that names this file means the producer did not judge it this run.
        const disclosed = findings.filter((f) => isDisclosureRow(owner.producer.id, f) && (fileOfLocation(f.location) === file || f.evidence.includes(file)));
        if (disclosed.length > 0) {
          return unverifiable(`${finding.taxonomy} cannot be scored fixed: producer ${owner.producer.id} did not judge ${file} on this run (${disclosed.map((f) => `${f.id}: ${f.title}`).join("; ")}); an unexamined file is not a fixed file`);
        }
      }
      // An unexamined file (absent, out of scope, unparseable) is the plainer reason, so it is stated first.
      const reason = notExaminedReason(file, targetDir, examined, unexamined, `producer ${owner.producer.id} (${owner.producer.applicableFiles.description})`, replay.syntaxVerdicts);
      if (reason !== undefined) return unverifiable(`${finding.taxonomy} cannot be scored fixed: ${reason}`);
      const gate = PRODUCER_GATES[owner.producer.id];
      const gated = typeof gate === "function"
        ? gate({ selected, reads, finding, file, targetDir, invoke: (files, rewritten) => replay.invoke(owner.producer, files, rewritten), sources: () => (sources ?? loadSources(targetDir)).filter((f) => !NON_PRODUCT.test(f.path)) })
        : [];
      if (gated.length > 0) return unverifiable(didNotJudge(finding, `producer ${owner.producer.id}`, file, gated));
      const moved = possibleMoves(findings, finding, file, options.delivered ?? [finding], m1);
      if (moved.length > 0) return unverifiable(movedReason(finding, file, `producer ${owner.producer.id}`, moved, m1));
      return { detectorId: finding.taxonomy, fired: false, output: `clean at ${file} (producer ${owner.producer.id} re-run over the checkout)` };
    } catch (error) {
      return unverifiable(failedReason(finding, `producer ${owner.producer.id}`, error, targetDir));
    } finally {
      if (options.replay === undefined) replay.dispose();
    }
  }
  if (owner.kind === "unowned") {
    if (!resolvesToDetector(finding.taxonomy)) {
      return unverifiable(`no detector re-run resolver for taxonomy "${finding.taxonomy}" — fix cannot be scored green. No producer known to fix-verify owns this taxonomy`);
    }
    const ruleId = harveyRuleOf(finding.taxonomy);
    return ruleId !== undefined ? rerunSemgrep(finding, ruleId, targetDir) : rerunRegistryPack(finding, targetDir, options.registry);
  }
  try {
    return rerunEngine(finding, owner.engine, file, targetDir, sources, options);
  } catch (error) {
    return unverifiable(failedReason(finding, `engine ${owner.engine.id}`, error, targetDir));
  }
}

// An error's message can quote the audited project's own text or a local path, so it is redacted, stripped and capped.
function failedReason(finding: Finding, by: string, error: unknown, targetDir: string): string {
  const message = (error instanceof Error ? error.message : String(error)).split(resolve(targetDir)).join("the checkout");
  const shown = redactTerminalText(message, { redact: (text) => redactSecrets(text), read: (text) => redactSecrets(text, heldSpellings(heldCredentials())) }, {
    removes: NOTHING_REMOVED,
    cut: (whole) => whole.replace(/[<>\p{Cc}]/gu, " ").slice(0, 200),
  });
  return `${finding.taxonomy} cannot be scored fixed: ${by} could not be re-run over the checkout: ${shown}`;
}

function rerunEngine(finding: Finding, engine: AstEngine, file: string, targetDir: string, sources: SourceInput[] | undefined, options: RerunOptions): DetectorRun {
  const unverifiable = (reason: string): DetectorRun => ({ detectorId: finding.taxonomy, fired: false, output: "", notRun: reason });
  const srcs = (sources ?? loadSources(targetDir)).filter((f) => !NON_PRODUCT.test(f.path));
  const emitted = engine.run(srcs, targetDir);
  const hits = emitted.filter((f) => fileOfLocation(f.location) === file && f.taxonomy === finding.taxonomy);
  if (hits.length > 0) return { detectorId: finding.taxonomy, fired: true, output: `still firing at ${hits.map((h) => h.location).join(", ")}` };
  const reason = notExaminedReason(file, targetDir, new Set(srcs.map((f) => f.path)), new Map(), `engine ${engine.id} (${engine.implementation.file})`);
  if (reason !== undefined) return unverifiable(`${finding.taxonomy} cannot be scored fixed: ${reason}`);
  const check = Object.entries(engine.checks).find(([taxonomy]) => globMatch(taxonomy, finding.taxonomy))?.[1];
  const unchecked = typeof check === "function"
    ? check({ taxonomy: finding.taxonomy, evidence: finding.evidence, file, emitted, sources: srcs, targetDir, delivered: options.delivered ?? [] })
    : [];
  if (unchecked.length > 0) return unverifiable(didNotJudge(finding, `engine ${engine.id}`, file, unchecked));
  // The AST engines emit M5/M7/M9 rows, so a move is judged on matching evidence (GitLab #1620).
  const moved = possibleMoves(emitted, finding, file, options.delivered ?? [finding], false);
  if (moved.length > 0) return unverifiable(movedReason(finding, file, `engine ${engine.id}`, moved, false));
  return { detectorId: finding.taxonomy, fired: false, output: `clean at ${file}` };
}
