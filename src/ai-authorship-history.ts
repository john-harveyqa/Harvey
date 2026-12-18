// GitLab#3094: M3 reads AI authorship from the delivered git history itself, so the result exists on any repository, with or
// without the Vitals tool's own hook log. Every git command goes through src/client-git.ts (`log`, `rev-list` and `rev-parse`
// are reviewed reads there), so a client's configuration, hooks and filters run nothing.
//
// What is read, and what is not: the history reachable from the delivered HEAD, limited to the commits that touch the target
// when the target is a folder inside a larger repository. Each commit's author and committer identity and its raw message are
// read as data (src/ai-authorship-patterns.ts decides what counts). Nothing in a commit is evaluated, interpolated into a
// command or printed: the row names tools and counts, never an author or an address, and a path is only ever a path git
// listed for an AI-attributed commit.
//
// Three outcomes, each with the number of commits examined (aiAuthorshipFinding gives each its row and class):
//   attributed  the history was read and some commits carry AI attribution; a count and the files they touched are the result.
//   none-found  the history was read in full and no commit carries AI attribution. Not "no AI tool was used": the method sees
//               only what a commit declares.
//   not-read    no history, a shallow or capped one with nothing found in it, or one git refused or failed to read.
import { gitNotInstalled, runClientGit } from "./client-git.js";
import type { Finding } from "./findings.js";
import { attributeCommit } from "./ai-authorship-patterns.js";
import { gitProbeRefusal } from "./scan/git-probe.js";
import { gitRefusalSummary } from "./scan/git-refusal.js";

/** The most commits read in one run, newest first; a longer history is read to here and says so. */
const MAX_COMMITS = 200_000;
/** The most output git may produce for the whole read (identities and messages of every examined commit). */
const READ_LIMIT = 256 * 1024 * 1024;
const MAX_FILES = 50_000;
const TIME_LIMIT_MS = 180_000;
const FIELDS = 6;

type NotReadCause = "no-git" | "git-missing" | "refused" | "no-commits" | "shallow" | "capped" | "unreadable";

export type AiAuthorshipHistory =
  | {
      outcome: "read";
      commitsExamined: number;
      /** The commits the history holds (or, for a folder inside a larger repository, the ones touching it). */
      commitsTotal: number;
      /** Every commit of the history was read: it is neither shallow nor longer than MAX_COMMITS. */
      complete: boolean;
      shallow: boolean;
      limitedToTarget: boolean;
      attributedCommits: number;
      byTool: Record<string, number>;
      /** Commits whose author, committer or co-author is an automation bot that is no AI coding tool: not counted above. */
      automationCommits: number;
      /** Target-relative paths the attributed commits touched, when git could list them. */
      files?: string[];
      filesNote?: string;
    }
  | { outcome: "not-read"; cause: NotReadCause; reason: string; commitsExamined: number };

const notRead = (cause: NotReadCause, reason: string, commitsExamined = 0): AiAuthorshipHistory => ({ outcome: "not-read", cause, reason, commitsExamined });

/** Why a git call failed, in words that name no path (the refusal text goes through the shared redaction). */
function failureReason(error: unknown, target: string): string {
  const code = (error as { code?: unknown }).code;
  if (code === "ENOBUFS") return "git's output passed the audit's read limit";
  if (code === "ETIMEDOUT") return "git did not finish within the audit's time limit";
  return gitRefusalSummary(error instanceof Error ? error.message : String(error), target);
}

interface ParsedCommit {
  sha: string;
  attributedTools: string[];
  automation: boolean;
}

/** Parses `%H NUL %an NUL %ae NUL %cn NUL %ce NUL %B NUL` per commit. A commit message holds no NUL, so the field count is fixed. */
function parseCommits(output: string, expected: number): ParsedCommit[] | undefined {
  const tokens = output.split("\0");
  if (tokens.length !== expected * FIELDS + 1 || tokens[tokens.length - 1]!.trim() !== "") return undefined;
  const commits: ParsedCommit[] = [];
  for (let at = 0; at < expected * FIELDS; at += FIELDS) {
    const sha = tokens[at]!.trim();
    if (!/^[0-9a-f]{40}(?:[0-9a-f]{24})?$/.test(sha)) return undefined;
    const attribution = attributeCommit({
      author: { name: tokens[at + 1]!, email: tokens[at + 2]! },
      committer: { name: tokens[at + 3]!, email: tokens[at + 4]! },
      message: tokens[at + 5]!,
    });
    commits.push({ sha, attributedTools: [...new Set(attribution.matches.map((match) => match.tool))], automation: attribution.automation });
  }
  return commits;
}

/** The target-relative paths the given commits touched, or why git could not list them. */
function attributedFiles(target: string, shas: readonly string[], limitedToTarget: boolean): { files?: string[]; filesNote?: string } {
  try {
    const listing = runClientGit(target, ["log", "--no-walk", "--stdin", "--name-only", "--format=tformat:%x00%H", ...(limitedToTarget ? ["--relative", "--", "."] : [])], {
      input: `${shas.join("\n")}\n`,
      maxBuffer: READ_LIMIT,
      timeout: TIME_LIMIT_MS,
    });
    const files = new Set<string>();
    for (const line of listing.split("\n")) {
      if (line === "" || line.startsWith("\0")) continue;
      if (files.size >= MAX_FILES) return { files: [...files].sort(), filesNote: `the list stops at ${MAX_FILES} files` };
      files.add(line);
    }
    return { files: [...files].sort() };
  } catch (error) {
    return { filesNote: `git could not list the files those commits touched: ${failureReason(error, target)}` };
  }
}

export function readAiAuthorshipHistory(target: string, maxCommits = MAX_COMMITS): AiAuthorshipHistory {
  let prefix: string;
  try {
    prefix = runClientGit(target, ["rev-parse", "--show-prefix"]).trim();
  } catch (error) {
    if (gitNotInstalled(error)) return notRead("git-missing", "git is not installed on the machine that ran the audit");
    const refusal = gitProbeRefusal(error);
    return refusal === undefined
      ? notRead("no-git", "the target is not inside a git repository, so it was delivered without its history")
      : notRead("refused", `git refused to read the target: ${gitRefusalSummary(refusal, target)}`);
  }
  const limitedToTarget = prefix !== "";
  const scope = limitedToTarget ? ["--", "."] : [];
  let shallow: boolean;
  let total: number;
  try {
    shallow = runClientGit(target, ["rev-parse", "--is-shallow-repository"]).trim() === "true";
    try {
      runClientGit(target, ["rev-parse", "--verify", "--quiet", "HEAD"]);
    } catch (error) {
      if ((error as { status?: number }).status === 1) return notRead("no-commits", "the repository has no commits: HEAD names nothing");
      throw error;
    }
    total = Number(runClientGit(target, ["rev-list", "--count", "HEAD", ...scope], { timeout: TIME_LIMIT_MS }).trim());
  } catch (error) {
    return notRead("unreadable", `git could not count the history: ${failureReason(error, target)}`);
  }
  if (!Number.isSafeInteger(total) || total < 0) return notRead("unreadable", "git returned a commit count that is not a number");
  if (total === 0) return notRead("no-commits", limitedToTarget ? "no commit in the history touches the target folder" : "the repository has no commits");

  const examined = Math.min(total, maxCommits);
  let commits: ParsedCommit[] | undefined;
  try {
    const output = runClientGit(target, ["log", `-n${examined}`, "--format=tformat:%H%x00%an%x00%ae%x00%cn%x00%ce%x00%B%x00", "HEAD", ...scope], { maxBuffer: READ_LIMIT, timeout: TIME_LIMIT_MS });
    commits = parseCommits(output, examined);
  } catch (error) {
    return notRead("unreadable", `git could not read the commits: ${failureReason(error, target)}`);
  }
  if (!commits) return notRead("unreadable", `git's log did not hold the ${examined} commit(s) its own count named, so the history changed during the read or its output was malformed`);

  const attributed = commits.filter((commit) => commit.attributedTools.length > 0);
  const complete = !shallow && examined === total;
  if (attributed.length === 0 && !complete) {
    return notRead(shallow ? "shallow" : "capped", shallow ? `the repository is a shallow clone: only ${total} commit(s) were delivered, so older history was not available to read` : `the history holds ${total} commits and the audit reads the newest ${maxCommits}`, examined);
  }
  const byTool: Record<string, number> = {};
  for (const commit of attributed) for (const tool of commit.attributedTools) byTool[tool] = (byTool[tool] ?? 0) + 1;
  const listed = attributed.length > 0 ? attributedFiles(target, attributed.map((commit) => commit.sha), limitedToTarget) : {};
  return {
    outcome: "read",
    commitsExamined: examined,
    commitsTotal: total,
    complete,
    shallow,
    limitedToTarget,
    attributedCommits: attributed.length,
    byTool,
    automationCommits: commits.filter((commit) => commit.automation && commit.attributedTools.length === 0).length,
    ...listed,
  };
}

/** The part of the history's scope a row states. */
function scopeText(history: Extract<AiAuthorshipHistory, { outcome: "read" }>): string {
  const of = history.limitedToTarget ? "the commits that touch this target folder" : "every commit reachable from the delivered HEAD";
  return history.complete ? `${history.commitsExamined} commit(s) examined: ${of}` : `${history.commitsExamined} of ${history.commitsTotal} commit(s) examined (${history.shallow ? "a shallow clone: older history was not delivered" : `the newest ${history.commitsExamined}`}): ${of}`;
}

const toolList = (byTool: Record<string, number>): string => Object.entries(byTool).sort(([a], [b]) => a.localeCompare(b)).map(([tool, count]) => `${tool} ${count}`).join(", ");

export const AI_AUTHORSHIP_ID = "M3-AIAUTHOR-00";
const METHOD_LIMIT = "The method reads what a commit declares (an author or committer identity, a co-author or marker trailer, a generated-with footer); AI use that left none of those in a commit is not visible to it, so a count is a lower bound and none found does not show that no AI tool was used.";

interface AiProvenanceReconciliation {
  /** Files either source attributes to AI, once each. */
  files: string[];
  vitalsFiles: number;
  historyFiles: number;
  both: number;
}

/**
 * One AI-provenance result from the two sources M3 has: the Vitals tool's hook log (Edit and Write events of a 30-day window)
 * and the delivered git history (any attributed commit). A file either names counts once. Neither source ever overrides
 * the other: they measure different things over different periods, a file one lists and the other does not is a
 * difference of coverage, not a disagreement, and absence in a source is no evidence against presence in the other. So the
 * union is the result and each source's own count is stated beside it.
 */
export function reconcileAiProvenance(vitalsFiles: readonly string[], history: AiAuthorshipHistory | undefined): AiProvenanceReconciliation {
  const fromHistory = history?.outcome === "read" ? history.files ?? [] : [];
  const vitals = new Set(vitalsFiles);
  const git = new Set(fromHistory);
  return {
    files: [...new Set([...vitals, ...git])].sort(),
    vitalsFiles: vitals.size,
    historyFiles: git.size,
    both: [...vitals].filter((file) => git.has(file)).length,
  };
}

/** The M3 row that states which of the three outcomes this run measured, with its class and the text that agrees with it. */
export function aiAuthorshipFinding(history: AiAuthorshipHistory | undefined, provenance: AiProvenanceReconciliation): Finding {
  const base = {
    id: AI_AUTHORSHIP_ID,
    taxonomy: "M3 — AI authorship from git history",
    severity: "Info" as const,
    category: "Maintainability" as const,
    status: "Open" as const,
    location: "(repository-wide)",
    value: 1,
    ease: 5,
    safety: 5,
    mechanical: true,
  };
  const reconciliation = `Reconciled with the Vitals hook log: ${provenance.vitalsFiles} file(s) from the hook log, ${provenance.historyFiles} from git history, ${provenance.both} in both, ${provenance.files.length} distinct. A file either source names counts once, and neither source overrides the other.`;
  if (history === undefined || history.outcome === "not-read") {
    const reason = history === undefined ? "the report was supplied pre-captured (--report), so the target's history was not read in this run" : history.reason;
    return {
      ...base,
      coverageClass: "core-not-run",
      title: "M3 AI authorship was not read from git history",
      confidence: "N/A",
      evidence: `AI authorship from git history: not read${history === undefined ? "" : `; ${history.commitsExamined} commit(s) examined`}. Why: ${reason}.\n${reconciliation}`,
      impact: "Whether the delivered history carries AI attribution is not known from this run, so the AI-authored share of the code is unassessed; this is not a finding that no AI tool was used.",
      fix: "Deliver the full git history (a clone with its .git directory, not a shallow clone or an archive export) and re-run M3.",
    };
  }
  const counted = `${scopeText(history)}.`;
  if (history.attributedCommits === 0) {
    return {
      ...base,
      coverageClass: "method-limit",
      title: `M3 AI authorship: no commit carries AI attribution (${history.commitsExamined} commit(s) examined)`,
      confidence: "Confirmed",
      evidence: `AI authorship from git history: read in full; ${counted} No commit carries AI attribution. ${METHOD_LIMIT}${history.automationCommits > 0 ? `\nAutomation that is no AI coding tool (dependency, release and CI bots) wrote or co-wrote ${history.automationCommits} commit(s); they are not counted.` : ""}\n${reconciliation}`,
      impact: "None to the findings themselves: this states what the history declares. It is not evidence that no AI tool wrote any of this code.",
      fix: "No action — this row is a method note, not a defect.",
    };
  }
  const files = history.files === undefined ? `the files those commits touched were not listed (${history.filesNote})` : `${history.files.length} distinct file(s) touched by them${history.filesNote ? ` (${history.filesNote})` : ""}`;
  return {
    ...base,
    // An attributed result over a history that was not delivered whole is a lower bound over part of it.
    coverageClass: history.complete ? "method-limit" : "core-not-run",
    title: `M3 AI authorship: ${history.attributedCommits} of ${history.commitsExamined} examined commit(s) carry AI attribution`,
    confidence: "Confirmed",
    evidence: `AI authorship from git history: ${history.complete ? "read in full" : "read in part"}; ${counted} ${history.attributedCommits} commit(s) carry AI attribution (${toolList(history.byTool)}; a commit naming two tools counts under each); ${files}. ${METHOD_LIMIT}${history.automationCommits > 0 ? `\nAutomation that is no AI coding tool wrote or co-wrote ${history.automationCommits} commit(s); they are not counted.` : ""}\n${reconciliation}`,
    impact: "AI-authored code under heavy iteration is the highest-likelihood home for looks-right-isn't bugs; the AI-authored high-churn rows of this module are drawn from these files.",
    fix: history.complete ? "Human-review the files named by the AI-authored high-churn rows; add tests before the next AI-assisted change." : "Deliver the full git history and re-run M3 so the whole history is read.",
  };
}
