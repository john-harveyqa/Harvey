// The INTERACTIVE fix-implementer (#1056, §8's diff-generating half). Operator ruling 2026-07-26: no
// automated Anthropic SDK, no API key — the diff is authored in the operator's own interactive Claude
// session, not by a call this repo makes. So the "implementer" splits into two halves that bracket that
// manual step:
//
//   1. emitFixPrompt — turn a verified finding + its FixPlan into a self-contained SPEC the operator
//      pastes into their session. It carries the finding, the source in scope, the intended change, the
//      write rails, and the acceptance criterion (the detector must STOP firing), so the diff comes back
//      already aimed at what the pipeline will check.
//   2. ingestFixDiff — take the operator's resulting diff and run it through the EXISTING rails
//      unchanged: executeFixDiff (rails + apply-clean + verifySuggestedFix) plus the detector-after
//      re-run AND the §2.1 client-verification half (#1272: the verify-harness discovers the client's
//      own commands, baselines them at the pinned commit, and re-runs them against the fixed source),
//      scored by computeGreen. The diff is UNTRUSTED, exactly as an LLM's was — a diff that does not
//      make the detector stop firing, or that breaks the client's own suite, is rejected (fail loud),
//      never delivered. Only a green result reaches the transport (a DRAFT PR), via deliverFix.
//
// Nothing here calls a model or reimplements a rail; it composes the pieces #885/#922/#923/#930 built.

import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { leftoversNote } from "../client-run-group.js";
import type { Finding } from "../findings.js";
import type { SourceInput } from "../detectors/common.js";
import { environmentCredentialValues, redactSecrets } from "../secret-redact.js";
import { redactTerminalLine } from "../terminal-controls.js";
import { detectorBefore, rerunDetector, type RegistryReplay } from "./detector-rerun.js";
import { executeFixDiff, type FixExecution } from "./execute.js";
import { fileOfLocation } from "./produce-plan.js";
import type { FixPlan } from "./plan.js";
import { DEFAULT_DIFF_CAP, parseDiffFacts, type DiffCap } from "./rails.js";
import {
  baselineCacheKey,
  buildVerificationEvidence,
  cmdKey,
  detectRunner,
  discoverClientCommands,
  extractCiRunSteps,
  linkNodeModules,
  runBaseline,
  withBaselineWorktree,
  type BaselineCache,
  type DiscoveredCommand,
} from "./verify-harness.js";
import { computeGreen, leftRunning, type CommandRun, type DetectorRun, type VerificationEvidence } from "./verify.js";

interface FixPromptInput {
  finding: Finding;
  plan: FixPlan;
  baselineCommit: string; // the pinned engagement commit the diff must apply against
  allowlist: string[]; // engagement path allowlist — the only paths the diff may touch
  diffCap?: DiffCap;
  sources: SourceInput[]; // the in-scope file(s), read from the target checkout, for code context
}

function sourceBlock(sources: SourceInput[], focusFile: string): string {
  const ordered = [...sources].sort((a, b) => (a.path === focusFile ? -1 : b.path === focusFile ? 1 : a.path.localeCompare(b.path)));
  return ordered
    .map((s) => `### ${s.path}${s.path === focusFile ? " (the finding is here)" : ""}\n\n\`\`\`\n${s.text.replace(/\n+$/, "")}\n\`\`\``)
    .join("\n\n");
}

// A finding id as the fix tier shows it, and as the word of a command the operator pastes into a shell: an id can hold a
// client's object name, so anything a shell would read is quoted.
export function shownFindingId(id: string): { shown: string; argument: string; note?: string } {
  const shown = redactTerminalLine(id);
  return {
    shown,
    argument: /^[\w@%+=:,./-]+$/.test(shown) ? shown : `'${shown.replaceAll("'", "'\\''")}'`,
    ...(shown === id ? {} : { note: "This finding id is not shown exactly as the findings file writes it: give --finding the id from that file." }),
  };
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

// A self-contained prompt/spec the operator pastes into an interactive Claude session. Everything the
// session needs to author a correct diff — and nothing that assumes access to this repo — lives inline.
export function emitFixPrompt(input: FixPromptInput): string {
  const { finding, plan } = input;
  const focusFile = fileOfLocation(finding.location);
  const cap = input.diffCap ?? DEFAULT_DIFF_CAP;
  const capText = `${cap.maxLines} changed lines across ${cap.maxFiles} files`;
  const id = shownFindingId(finding.id);

  return `# Fix implementation task — finding ${id.shown}

You are implementing a single, surgical, behavior-preserving code fix. Return ONLY a unified diff
(\`git apply\`-compatible, with \`a/\` and \`b/\` path prefixes) — no prose, no code fences around the diff.

## The finding
- **id**: ${id.shown}
- **title**: ${redactTerminalLine(finding.title)}
- **severity / category / confidence**: ${finding.severity} / ${finding.category} / ${finding.confidence}
- **detector (taxonomy)**: ${finding.taxonomy}
- **location**: ${finding.location}
- **evidence**: ${finding.evidence.trim()}
- **impact**: ${finding.impact.trim()}

## Intended change
${plan.approach.trim()}

## The code in scope
${sourceBlock(input.sources, focusFile)}

## Write rails — the diff is rejected if it breaks any of these
- Applies cleanly against baseline commit \`${input.baselineCommit}\`.
- Touches ONLY paths matching this allowlist: ${input.allowlist.map((p) => `\`${p}\``).join(", ")}.
- Never touches secrets/\`.env\`, keys, CI workflows, \`.git\`, migrations, lockfiles, or dependency/config manifests.
- Stays within the engagement diff cap (${capText}).
- Behavior-preserving: fixes the finding without changing unrelated behavior; adds no new dependency.

## Acceptance criterion — this is exactly what the pipeline re-checks
The detector **${finding.taxonomy}** must STOP firing at \`${finding.location}\` once your diff is applied.
Applying cleanly is necessary but NOT sufficient: a cosmetic edit that leaves the detector firing is
rejected. Aim the change at the evidence above.

## When done
Save the diff to a file and hand it back to the pipeline:

    tools/harvey-tsx src/cli/fix-interactive.ts <findings.json> <manifest.json> --target <client-checkout> --finding ${id.argument} --apply-diff <your-diff-file>
${id.note ? `\n${id.note}\n` : ""}`;
}

interface IngestInput {
  finding: Finding;
  diff: string;
  targetDir: string; // the client checkout — a git repo, never Harvey's
  baselineCommit: string;
  allowlist: string[];
  diffCap?: DiffCap;
  // #1272: overrides the lockfile-derived runner for the §2.1 client checks, which used to be
  // hardcoded `clientChecks: []`. Absent ⇒ detectRunner reads it off the target's own lockfile.
  runner?: string;
  attempts?: number; // which escalation attempt produced this diff — recorded in the evidence
  registry?: RegistryReplay; // #1365: original registry rule bytes; absent ⇒ registry findings notRun
  /**
   * #1529: a baseline run is the most expensive thing in the pipeline and it is IDENTICAL for every
   * finding in one batch — same checkout, same pinned commit, same discovered command. Caching it
   * per call made an N-fix batch run the client's own suite 2N times where it used to run it zero.
   * Supply one map for the whole batch and each distinct command is baselined once. Absent ⇒ the
   * old per-call behaviour, which is what a single interactive ingest wants.
   */
  baselineCache?: BaselineCache;
}

// The monorepo rule (§2.1): each workspace the diff touches, plus the root. A file's workspace is
// the nearest ancestor directory that has its own package.json.
function affectedWorkspaces(targetDir: string, files: string[]): string[] {
  const out = new Set<string>();
  for (const f of files) {
    for (let dir = dirname(f); dir !== "." && dir !== "/" && dir !== ""; dir = dirname(dir)) {
      if (existsSync(join(targetDir, dir, "package.json"))) {
        out.add(dir);
        break;
      }
    }
  }
  return [...out].sort();
}

/** Why a check that failed on the baseline inside the sandbox has no verdict (GitLab #2454). */
function sandboxedBaselineFailure(cause: CommandRun["sandboxCause"]): string {
  const where = "failed on the baseline inside Harvey's sandbox, which gives the client's commands no network and no file outside the checkout";
  if (cause?.cause === "sandbox-denial") return `${where}, and the sandbox denied it ${cause.runnerFailed ? "even its runner with a no-op script" : "beyond a control run"}: ${cause.denied.join(", ")}`;
  if (cause?.cause === "unknown") return `${where}; whether the sandbox caused it has no deterministic signal: ${cause.reason}`;
  return where;
}

// A workflow `run:` step carrying a GitHub expression (`${{ secrets.X }}`, `${{ matrix.y }}`) has no
// meaning outside Actions, so it is recorded skipped:"needs-ci" rather than run locally and failed
// for a reason that is not the fix's fault (§2.2).
function needsCi(c: DiscoveredCommand): boolean {
  return c.source.startsWith("ci-workflow") && (c.notRunnableLocally !== undefined || c.command.includes("${{"));
}

interface IngestResult {
  execution: FixExecution; // rails + apply-clean gate, verbatim from executeFixDiff
  evidence: VerificationEvidence; // detector-before/after + green, decided by computeGreen
  green: boolean;
  rejected: boolean; // !green — the diff is not shippable
  rejectReason?: string; // named reason, for the operator and the handoff (fail loud, never silent)
  /**
   * What the §2.1 baseline actually cost THIS ingest (#1529). `requested` is every discovered
   * command; `executed` is the subset this call had to run because no shared cache already held it.
   * Reported rather than inferred: a batch that shares a cache and a batch that does not are
   * otherwise indistinguishable in the artifact, which is how the 2N cost went unnoticed.
   */
  baseline: {
    requested: number;
    executed: number;
    durationMs: number;
    checks: { command: string; workspace: string; exitCode: number }[];
  };
}

// Run the operator's diff through the existing rails and score it. `green` is DECIDED by computeGreen —
// this never asserts it. A non-green result is REJECTED with a reason; only a green result should reach
// deliverFix (the caller's transport step). The detector re-run rides inside executeFixDiff's single
// worktree, so the same applied source both clears the apply gate and answers "does it still fire".
const hideCredentials = (text: string): string => redactSecrets(text, environmentCredentialValues(process.env));

/**
 * The baseline a batch records in its own documents (GitLab #2492): the commit id a run resolved the name to, else the name
 * through the shared redaction. A run that stopped before resolving it (the rails, a name that does not resolve) records the
 * name, which the ingest has already redacted.
 */
export function recordedBaseline(name: string, executions: readonly { baselineCommit: string }[]): string {
  const shown = hideCredentials(name);
  return executions.find((e) => e.baselineCommit !== shown)?.baselineCommit ?? shown;
}

export async function ingestFixDiff(input: IngestInput): Promise<IngestResult> {
  const facts = parseDiffFacts(input.diff);
  const commands = discoverClientCommands(
    input.targetDir,
    affectedWorkspaces(input.targetDir, [...facts.files, ...facts.createdFiles]),
    input.runner ?? detectRunner(input.targetDir),
    extractCiRunSteps(join(input.targetDir, ".github/workflows")),
  );

  // §2.1 step 3, computed LAZILY: a baseline run of the client's own suite is the most expensive
  // thing in the pipeline, and a rails-blocked or non-applying diff never needs one. The hook below
  // is only reached once the diff has cleared the apply gate.
  //
  // And computed ONCE PER DISTINCT COMMAND across a batch when a cache is supplied (#1529). Only the
  // commands the cache is missing are run, in one worktree; the results are written back so the next
  // finding reads them. A FAILING baseline caches exactly like a passing one — that is the point, not
  // a side effect: every finding sharing that command must still record
  // `skipped: "pre-existing-failure-on-baseline"`, and dropping the failure from the second fix's
  // evidence would re-attribute a pre-existing break to the fix.
  let baselineRuns: Map<string, CommandRun> | undefined;
  let baselineRequested = 0;
  let baselineExecuted = 0;
  let baselineMs = 0;
  const baseline = async (baselineCommit: string): Promise<Map<string, CommandRun>> => {
    if (baselineRuns) return baselineRuns;
    const cache = input.baselineCache;
    const cacheKey = (c: DiscoveredCommand) => baselineCacheKey(input.targetDir, baselineCommit, c);
    const runnableCommands = commands.filter((c) => !needsCi(c) && c.discoveryFailure === undefined);
    const missing = cache ? runnableCommands.filter((c) => !cache.has(cacheKey(c))) : runnableCommands;
    baselineRequested = commands.length;
    baselineExecuted = missing.length;
    const started = Date.now();
    if (!cache) {
      const fresh = missing.length === 0
        ? new Map<string, CommandRun>()
        : await withBaselineWorktree(input.targetDir, baselineCommit, (root) => runBaseline(missing, root));
      baselineMs = Date.now() - started;
      return (baselineRuns = fresh);
    }
    // The cache entries are registered BEFORE the first await (#1464): once the ingest is async, a
    // sibling component sharing this cache reaches here while the worktree run is still in flight,
    // and a map populated only on completion would send it off to run the same suite again.
    if (missing.length > 0) {
      const fresh = withBaselineWorktree(input.targetDir, baselineCommit, (root) => runBaseline(missing, root));
      for (const c of missing) {
        cache.set(
          cacheKey(c),
          fresh.then((m) => {
            const run = m.get(cmdKey(c));
            if (!run) throw new Error(`baseline produced no result for \`${c.command}\` — refusing to score a fix against a baseline that did not run`);
            return run;
          }),
        );
      }
    }
    const settled = await Promise.all(runnableCommands.map(async (c) => [cmdKey(c), await cache.get(cacheKey(c))] as const));
    baselineMs = Date.now() - started;
    return (baselineRuns = new Map(settled.flatMap(([k, run]) => (run ? [[k, run] as const] : []))));
  };

  const execution = await executeFixDiff(input.finding.id, input.diff, {
    targetDir: input.targetDir,
    baselineCommit: input.baselineCommit,
    allowlist: input.allowlist,
    diffCap: input.diffCap,
    detectorAfter: (worktree) => rerunDetector(input.finding, worktree, undefined, { registry: input.registry }),
    evidence: async (worktree, detectorAfter, fixCommit, baselineCommit) => {
      linkNodeModules(input.targetDir, worktree);
      return buildVerificationEvidence(
        {
          findingId: input.finding.id,
          baselineCommit,
          ...("commit" in fixCommit
            ? { worktreeCommit: fixCommit.commit, fixCommitDate: fixCommit.date }
            : { worktreeCommit: baselineCommit, fixCommitNotMade: fixCommit.notMade }),
          detectorBefore: detectorBefore(input.finding),
          detectorAfter,
          commands,
          baseline: await baseline(baselineCommit),
          needsCi,
          attempts: input.attempts ?? 1,
        },
        worktree,
      );
    },
  });

  const detectorAfter: DetectorRun = execution.detectorAfter ?? {
    detectorId: input.finding.taxonomy,
    fired: false,
    output: "",
    notRun: `detector was not re-run — the diff did not clear the apply gate (outcome "${execution.outcome}": ${execution.abortReason ?? execution.verification ?? (execution.railViolations.join("; ") || "no verified worktree")})`,
  };

  // The harness assembles the evidence inside the fixed worktree; when the diff never got there,
  // the fallback record says so and carries an empty clientChecks, which is NOT green (#1272).
  const evidence: VerificationEvidence = execution.evidence ?? {
    findingId: input.finding.id,
    worktreeCommit: execution.baselineCommit,
    baselineCommit: execution.baselineCommit,
    fixCommitNotMade: "the diff was not applied and verified in Harvey's clone",
    detectorBefore: detectorBefore(input.finding),
    detectorAfter,
    clientChecks: [],
    green: false,
    attempts: input.attempts ?? 1,
  };
  const green = computeGreen(evidence);
  const failedChecks = evidence.clientChecks.filter((c) => c.skipped === undefined && c.exitCode !== 0);
  // 410-R2-1: a fix held back by the sandbox was told "no client verify command could be discovered", which is false
  // and sends the operator to add a script the project already has.
  const unverified = evidence.clientChecks.filter((c) => c.skipped === "not-verified-in-sandbox");
  const besideLeftovers = evidence.clientChecks.filter(leftRunning);

  const rejectReason = green
    ? undefined
    : execution.outcome !== "diff-verified"
      ? `diff did not clear the rails/apply gate (${execution.outcome}): ${execution.abortReason ?? execution.verification ?? (execution.railViolations.join("; ") || "unknown")}`
      : detectorAfter.notRun !== undefined
        ? `detector ${input.finding.taxonomy} could not be re-run: ${detectorAfter.notRun}`
        : detectorAfter.fired
          ? `detector ${input.finding.taxonomy} still fires after the fix — the diff applies but does not resolve the finding`
          : failedChecks.length > 0
            ? `the detector is clean but the client's own checks FAIL after the fix: ${failedChecks.map((c) => `${c.command} (exit ${c.exitCode})`).join(", ")}`
            : unverified.length > 0
              ? `the detector is clean but ${unverified.length} client check(s) were not-verified-in-sandbox, so the client half has no verdict: ${unverified.map((c) => `${c.command} (${c.notRun !== undefined ? `not run: ${c.notRun}` : sandboxedBaselineFailure(c.sandboxCause)})`).join("; ")}. ${unverified.some((c) => c.notRun === undefined) ? "For a check that failed inside the sandbox, HARVEY_CLIENT_SANDBOX_LOOPBACK=1 opens the loopback interface for a suite that starts its own server. " : ""}HARVEY_CLIENT_SANDBOX=unavailable runs the checks with no sandbox`
            : besideLeftovers.length > 0
              ? `the detector is clean but Harvey could not end every process the client's checks left running, so a check may have run beside one and the client half has no verdict: ${besideLeftovers.map((c) => `${c.command} (${leftoversNote(c.leftovers ?? [])})`).join("; ")}. Run the fix again`
            : `no client verify command could be discovered in the target checkout — the §2.1 client half cannot be evidenced, so this fix is not verifiable green (add a verify/check/ci/test script, or a pull_request-triggered workflow, to the target)`;

  // 424-S2-1: the reason reaches the client handoff (fix-handoff.json), so it goes through the shared redaction.
  const hide = hideCredentials;
  // 2492: once the name resolves, execution.baselineCommit is the commit id and every record carries only that. The name
  // itself survives in the records of a run that stopped before resolving it (a name that does not resolve, the rails),
  // so those go through the redaction; it leaves a commit id and an ordinary ref name unchanged.
  const shownBaseline = hide(execution.baselineCommit);
  const shownDetectorAfter: DetectorRun = evidence.detectorAfter.notRun === undefined ? evidence.detectorAfter : { ...evidence.detectorAfter, notRun: hide(evidence.detectorAfter.notRun) };

  return {
    execution: { ...execution, baselineCommit: shownBaseline, ...(execution.abortReason === undefined ? {} : { abortReason: hide(execution.abortReason) }) },
    evidence: {
      ...evidence,
      green,
      baselineCommit: shownBaseline,
      worktreeCommit: evidence.worktreeCommit === execution.baselineCommit ? shownBaseline : evidence.worktreeCommit,
      detectorAfter: shownDetectorAfter,
    },
    green,
    rejected: !green,
    ...(rejectReason === undefined ? {} : { rejectReason: hide(rejectReason) }),
    // Zeroes here mean the baseline was never REACHED (a rails-blocked or non-applying diff), which
    // is a different fact from "it ran and cost nothing".
    baseline: {
      requested: baselineRequested,
      executed: baselineExecuted,
      durationMs: baselineMs,
      checks: commands.flatMap((command) => {
        const run = baselineRuns?.get(cmdKey(command));
        return run ? [{ command: command.command, workspace: command.workspace, exitCode: run.exitCode }] : [];
      }),
    },
  };
}
