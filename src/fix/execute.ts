// The first executing stage of the fix pipeline (#885): take an implementer-produced unified diff
// for a screened finding, put it through the §3 rails, and prove it applies against a DISPOSABLE
// worktree cut at the pinned engagement commit. See docs/design/fix-implementation.md §1.4/§2/§3.
//
// What this deliberately does NOT do: write to the client's working tree, create a branch, push a
// ref, or open a PR. The output is an inert, reviewable diff plus an execution record — the operator
// gate (§1.5) still sits between this and anything reaching the client. The branch/push/PR transport
// is tracked separately; nothing here can reach it.
//
// It routes through the existing pieces rather than restating them: rails.ts decides what may be
// touched, and src/trackers/fix-diff.ts verifySuggestedFix owns apply/effect/revert. The rails run
// BEFORE a worktree exists, so a denylisted or oversized diff never reaches git at all.

import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, isAbsolute, join } from "node:path";
import { buildFixCommit, checkoutClientCommit, runClientGitAsync } from "../client-git.js";
import { gitRefusalSummary } from "../scan/git-refusal.js";
import { verifySuggestedFix } from "../trackers/fix-diff.js";
import { blastRadiusOf, checkBlastRadius, parseDiffFacts, type DiffCap } from "./rails.js";
import { fixCommitMessage } from "./result.js";
import type { DetectorRun, VerificationEvidence } from "./verify.js";
import { removeOrReport } from "../bounded-removal.js";

// "diff-verified" is the only success, and it still means an INERT diff on disk — never an applied
// fix. Everything else names why not, so a caller cannot mistake silence for success.
export type ExecutionOutcome = "diff-verified" | "rails-blocked" | "verify-failed" | "aborted";

export interface FixExecution {
  findingId: string;
  outcome: ExecutionOutcome;
  baselineCommit: string;
  files: string[];
  createdFiles: string[];
  changedLines: number;
  railViolations: string[];
  verification?: string; // how verifySuggestedFix decided, verbatim
  abortReason?: string;
  // Present only when `detectorAfter` was supplied AND the diff verified: the finding's own detector
  // re-run against the applied worktree (§2.3). Absent ⇒ the detector was never re-run here (no hook,
  // or the diff didn't clear the apply gate) — a caller must treat that as not-clean, never as green.
  detectorAfter?: DetectorRun;
  // Present only when the `evidence` hook was supplied and the detector re-ran: the full §2 evidence,
  // client checks included, assembled INSIDE the applied worktree (#1272). Absent ⇒ the client half
  // was never gathered here, which computeGreen refuses to score as green.
  evidence?: VerificationEvidence;
  // GitLab #2442: present when the diff was applied for the detector re-run. The fix commit (the diff committed on the
  // baseline in the clone, before any client command ran there) and its date, or why none was made.
  fixCommit?: FixCommit;
}

export type FixCommit = { commit: string; date: string } | { notMade: string };

interface ExecuteOptions {
  targetDir: string; // the client checkout — a git repo, never this one
  baselineCommit: string; // pinned engagement commit the diff was written against
  allowlist: string[]; // engagement path allowlist (§3.1 rule 3)
  diffCap?: DiffCap;
  // Optional ground-truth check run inside the worktree after the diff applies (§2.2). Absent ⇒
  // apply-clean is the only gate, and the record says so.
  effectCommand?: string[];
  // Optional detector-after re-run (§2.3): once the diff applies clean, apply it into the worktree and
  // re-run the finding's own detector against the FIXED source. The interactive implementer (#1056)
  // uses this to score green from the same disposable worktree — the untrusted operator diff has to
  // make the detector stop firing, not just apply. Absent ⇒ apply-clean is the whole gate.
  detectorAfter?: (worktreeDir: string) => DetectorRun | Promise<DetectorRun>;
  // Optional §2.1/§2.2 client-verification pass (#1272): once the diff is applied into the worktree
  // and the detector has re-run, assemble the FULL verification evidence there — discovered client
  // commands actually executed against the fixed source, scored against a baseline. Runs only when
  // `detectorAfter` also ran, because green needs both halves and the assembler takes the detector
  // result as an input. Absent ⇒ the client half was not gathered and `evidence` is absent with it.
  // `baselineCommit` is the commit id the name resolved to (GitLab #2492), never the name the caller supplied.
  evidence?: (worktreeDir: string, detectorAfter: DetectorRun, fixCommit: FixCommit, baselineCommit: string) => VerificationEvidence | Promise<VerificationEvidence>;
}

// stderr is piped, not inherited: the client repo's git chatter (a failed rev-parse) is this module's
// control flow, not the operator's report. GitLab #2348: only reads run in the client's repository.
async function git(cwd: string, args: string[]): Promise<string> {
  return (await runClientGitAsync(cwd, args)).trim();
}

async function gitCommonDir(dir: string): Promise<string> {
  // GitLab #3114: which repository holds a folder is asked of whatever repository does, Harvey's own included; no history is read.
  const out = (await runClientGitAsync(dir, ["rev-parse", "--git-common-dir"], { repository: "work-tree-inventory" })).trim();
  return realpathSync.native(isAbsolute(out) ? out : join(dir, out));
}

// Harvey must never be its own fix target: a diff scoped to a client repo that lands here would be
// a self-modification with no operator gate in front of it. Worktrees share --git-common-dir with
// their primary checkout, so this also catches "target is a Harvey worktree".
async function assertNotHarveyItself(targetDir: string): Promise<void> {
  const self = await gitCommonDir(dirname(fileURLToPath(import.meta.url)));
  if ((await gitCommonDir(targetDir)) === self) {
    throw new Error(`refusing to execute a fix against Harvey's own repository (${targetDir})`);
  }
}

// #1464: async end to end. Every child process this reaches — the git checkout here (its clone is synchronous),
// verifySuggestedFix's `git apply`, and the client's own suite under the evidence hook — is now
// spawned rather than spawnSync'd, so an independent fix running in another slot makes progress
// while this one waits on the OS. The detector-after hook is awaited too, so a resolver that is
// itself async plugs in without changing this signature; today's resolvers are in-process AST
// engines plus an execFileSync semgrep replay (src/scan/semgrep.ts), so that ONE step still
// occupies the loop while it runs. Both facts are reported by the CLI, never assumed.
export async function executeFixDiff(findingId: string, diff: string, opts: ExecuteOptions): Promise<FixExecution> {
  const facts = parseDiffFacts(diff);
  const base: FixExecution = {
    findingId,
    outcome: "aborted",
    baselineCommit: opts.baselineCommit,
    files: facts.files,
    createdFiles: facts.createdFiles,
    changedLines: facts.changedLines,
    railViolations: [],
  };

  if (facts.unsupportedMetadata.length > 0) {
    return { ...base, outcome: "rails-blocked", railViolations: facts.unsupportedMetadata };
  }

  if (facts.files.length + facts.createdFiles.length === 0) {
    return { ...base, abortReason: "diff declares no file changes" };
  }

  const rails = checkBlastRadius(blastRadiusOf(facts), opts.allowlist, opts.diffCap);
  if (!rails.ok) {
    return { ...base, outcome: "rails-blocked", railViolations: (rails.violation ?? "").split("; ") };
  }

  await assertNotHarveyItself(opts.targetDir);
  // GitLab #2492: the name is resolved ONCE, here in the operator's checkout, and only the commit id goes on. Every later
  // step (the clone's checkout, the fix commit, the baseline cache key, the evidence, the push recipe) used to resolve the
  // name again in a different repository, where `origin/x` is another commit, and carried the name itself into the records.
  // The id is not pinned to 40 hex: a SHA-256 repository's is 64.
  let baselineCommit: string;
  try {
    baselineCommit = await git(opts.targetDir, ["rev-parse", "--verify", `${opts.baselineCommit}^{commit}`]);
  } catch (error) {
    // 390-R1-2: only git's own "no such commit" is that. A refusal (the launcher's own-repository rule, GitLab #3114,
    // or git's) stops the run for another reason, and the operator reads which.
    const message = error instanceof Error ? error.message : String(error);
    if (/fatal: Needed a single revision/.test(message)) return { ...base, abortReason: `baseline commit ${opts.baselineCommit} not found in the target checkout` };
    return { ...base, abortReason: `the baseline commit ${opts.baselineCommit} was not resolved, because the target's repository was not read: ${gitRefusalSummary(message, opts.targetDir)}` };
  }
  base.baselineCommit = baselineCommit;

  // GitLab #2348: a clone Harvey makes, not a worktree of the client's repository. A `worktree add` there ran the
  // hooks (file and configuration ones) and filters the client's configuration names, including configuration only a
  // linked worktree's context includes; a clone copies none of it, and nothing is written into the client's repository.
  // GitLab #2506: the real path, recorded before any client command runs here (src/client-sandbox.ts recordedRunCopy).
  const worktree = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-fix-")));
  try {
    try {
      await checkoutClientCommit(opts.targetDir, worktree, baselineCommit);
    } catch (error) {
      // GitLab #2420, #2421: a refused or failed baseline checkout leaves no tree to verify against, so the fix is not
      // assessed. Only the launcher's own reason is kept: git's stderr would name machine-local paths.
      const message = error instanceof Error ? error.message : String(error);
      const reason = message.startsWith("client-git: ") ? message.slice("client-git: ".length) : "git could not check out the baseline commit in Harvey's clone of the client's repository";
      return { ...base, abortReason: `not assessed: the baseline checkout did not complete, so the diff was never applied or verified (${reason})` };
    }
    const result = await verifySuggestedFix(diff, { targetDir: worktree, effectCommand: opts.effectCommand });
    if (!result.verified) return { ...base, outcome: "verify-failed", verification: result.detail };
    // Detector-after (§2.3): verifySuggestedFix only `git apply --check`s, so the worktree is still at
    // baseline. Apply the diff for real, then re-run the detector against the fixed source. The worktree
    // is disposed in the finally, so no revert is needed.
    let detectorAfter: DetectorRun | undefined;
    let fixCommit: FixCommit | undefined;
    if (opts.detectorAfter) {
      await applyDiff(worktree, diff);
      fixCommit = commitFix(worktree, findingId, diff, baselineCommit);
      detectorAfter = await opts.detectorAfter(worktree);
    }
    const evidence = detectorAfter && fixCommit && opts.evidence ? await opts.evidence(worktree, detectorAfter, fixCommit, baselineCommit) : undefined;
    return {
      ...base,
      outcome: "diff-verified",
      verification: result.detail,
      ...(detectorAfter ? { detectorAfter } : {}),
      ...(evidence ? { evidence } : {}),
      ...(fixCommit ? { fixCommit } : {}),
    };
  } finally {
    // The clone is Harvey's own directory: removing it touches nothing of the client's repository.
    removeOrReport(worktree, "fix verification's checkout");
  }
}

// The date is whole seconds in UTC, so the recipe the evidence records rebuilds the same commit at push time.
function commitFix(clone: string, findingId: string, diff: string, baseline: string): FixCommit {
  const date = `${Math.floor(Date.now() / 1000)} +0000`;
  try {
    return { commit: buildFixCommit(clone, { baseline, diff, message: fixCommitMessage(findingId), date }), date };
  } catch (error) {
    // Only the launcher's own reason is kept: git's stderr would name machine-local paths.
    const message = error instanceof Error ? error.message : String(error);
    return { notMade: message.startsWith("client-git: ") ? message.slice("client-git: ".length) : "git did not commit the diff on the baseline in Harvey's clone" };
  }
}

async function applyDiff(worktree: string, diff: string): Promise<void> {
  await runClientGitAsync(worktree, ["apply", "-"], { input: diff });
}
