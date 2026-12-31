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
import { gitNotInstalled, ownRepositoryRefusalKind, runClientGit } from "./client-git.js";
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
const FIELDS = 7;
/** The most characters of one commit message the parser scans (its first and last halves); a longer message is cut and counted. */
const MESSAGE_SCAN_LIMIT = 1024 * 1024;
/** The most message characters scanned in one run; commits past it are matched on identities only and counted. */
const TOTAL_SCAN_LIMIT = 64 * 1024 * 1024;

/**
 * The window a file's AI share is measured over: the 90 days the churn label of M3's high-churn signal is measured over
 * (the reduced tier's `git log --since=90 days ago` and Vitals' churn window). A file is AI-authored for the high-churn
 * conjunction when at least AI_SHARE_THRESHOLD of the commits that changed it in that window are attributed: a majority, so
 * one attributed commit among many human changes, or one long ago, does not make a file AI-authored (GitLab#3094 round 1,
 * 166-R1-2; the calibration negative M3-N-AIPROV-HUMAN).
 */
export const AI_WINDOW_DAYS = 90;
export const AI_SHARE_THRESHOLD = 0.5;

type NotReadCause = "no-git" | "git-missing" | "refused" | "no-commits" | "shallow" | "capped" | "scan-limit" | "unreadable";

/** One file's share of attributed changes in the window. */
export interface AiFileShare {
  /** Repository-root-relative, the base Vitals, its hook log and the reduced tier use. */
  file: string;
  attributed: number;
  changes: number;
}

export type AiAuthorshipHistory =
  | {
      outcome: "read";
      commitsExamined: number;
      /** The commits the history holds (or, for a folder inside a larger repository, the ones touching it). */
      commitsTotal: number;
      /** Every commit was read and scanned in full: not shallow, not longer than MAX_COMMITS, no message cut or left unscanned. */
      complete: boolean;
      shallow: boolean;
      limitedToTarget: boolean;
      /** Commit messages cut to MESSAGE_SCAN_LIMIT, and commits whose message was not scanned at all past TOTAL_SCAN_LIMIT. */
      messagesCut: number;
      messagesUnscanned: number;
      messageScanLimit: number;
      totalScanLimit: number;
      attributedCommits: number;
      byTool: Record<string, number>;
      /** Commits in the AI window, and the attributed ones among them. */
      windowCommits: number;
      attributedWindowCommits: number;
      /** Commits whose author, committer or co-author is an automation bot that is no AI coding tool: not counted above. */
      automationCommits: number;
      /** Files whose attributed share of the window's changes reaches the threshold, when git could list them. */
      files?: AiFileShare[];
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
  /** Committer time, seconds since the epoch. */
  time: number;
  attributedTools: string[];
  automation: boolean;
}

/** Parses `%H %ct %an %ae %cn %ce %B`, each NUL-ended, per commit. A commit message holds no NUL, so the field count is fixed. */
function parseCommits(output: string, expected: number, messageLimit: number, totalLimit: number): { commits: ParsedCommit[]; cut: number; unscanned: number } | undefined {
  const tokens = output.split("\0");
  if (tokens.length !== expected * FIELDS + 1 || tokens[tokens.length - 1]!.trim() !== "") return undefined;
  const commits: ParsedCommit[] = [];
  let scanned = 0;
  let cut = 0;
  let unscanned = 0;
  for (let at = 0; at < expected * FIELDS; at += FIELDS) {
    const sha = tokens[at]!.trim();
    const time = Number(tokens[at + 1]);
    if (!/^[0-9a-f]{40}(?:[0-9a-f]{24})?$/.test(sha) || !Number.isSafeInteger(time)) return undefined;
    let message = tokens[at + 6]!;
    if (scanned >= totalLimit) {
      message = "";
      unscanned += 1;
    } else if (message.length > messageLimit) {
      const half = Math.floor(messageLimit / 2);
      message = `${message.slice(0, half)}\n${message.slice(-half)}`;
      cut += 1;
    }
    scanned += message.length;
    const attribution = attributeCommit({ author: { name: tokens[at + 2]!, email: tokens[at + 3]! }, committer: { name: tokens[at + 4]!, email: tokens[at + 5]! }, message });
    commits.push({ sha, time, attributedTools: [...new Set(attribution.matches.map((match) => match.tool))], automation: attribution.automation });
  }
  return { commits, cut, unscanned };
}

/**
 * Each file's attributed share of the changes the window's commits made to it, and those that reach the threshold. Paths are
 * the repository's own (no `--relative`): the base Vitals and the reduced tier report in, so the join with them is by path.
 */
function windowedFiles(target: string, window: readonly ParsedCommit[], limitedToTarget: boolean): { files?: AiFileShare[]; filesNote?: string } {
  const attributed = new Set(window.filter((commit) => commit.attributedTools.length > 0).map((commit) => commit.sha));
  try {
    const listing = runClientGit(target, ["log", "--no-walk", "--stdin", "--name-only", "--format=tformat:%x00%H", ...(limitedToTarget ? ["--", "."] : [])], {
      input: `${window.map((commit) => commit.sha).join("\n")}\n`,
      maxBuffer: READ_LIMIT,
      timeout: TIME_LIMIT_MS,
    });
    const shares = new Map<string, AiFileShare>();
    let current = "";
    let full = false;
    for (const line of listing.split("\n")) {
      if (line === "") continue;
      if (line.startsWith("\0")) {
        current = line.slice(1);
        continue;
      }
      let share = shares.get(line);
      if (share === undefined) {
        if (shares.size >= MAX_FILES) {
          full = true;
          continue;
        }
        share = { file: line, attributed: 0, changes: 0 };
        shares.set(line, share);
      }
      share.changes += 1;
      if (attributed.has(current)) share.attributed += 1;
    }
    const files = [...shares.values()].filter((share) => share.attributed / share.changes >= AI_SHARE_THRESHOLD).sort((a, b) => a.file.localeCompare(b.file));
    return { files, ...(full ? { filesNote: `the file list stops at ${MAX_FILES} files` } : {}) };
  } catch (error) {
    return { filesNote: `git could not list the files the window's commits touched: ${failureReason(error, target)}` };
  }
}

export function readAiAuthorshipHistory(target: string, options: { maxCommits?: number; now?: number; messageScanLimit?: number; totalScanLimit?: number } = {}): AiAuthorshipHistory {
  const maxCommits = options.maxCommits ?? MAX_COMMITS;
  const messageLimit = options.messageScanLimit ?? MESSAGE_SCAN_LIMIT;
  const totalLimit = options.totalScanLimit ?? TOTAL_SCAN_LIMIT;
  const windowStart = Math.floor((options.now ?? Date.now()) / 1000) - AI_WINDOW_DAYS * 86_400;
  let prefix: string;
  try {
    prefix = runClientGit(target, ["rev-parse", "--show-prefix"]).trim();
  } catch (error) {
    if (gitNotInstalled(error)) return notRead("git-missing", "git is not installed on the machine that ran the audit");
    const refusal = gitProbeRefusal(error);
    return refusal === undefined
      ? notRead("no-git", "the target is not inside a git repository, so it was delivered without its history")
      // GitLab #3114: the launcher's own refusal (a repository that is not the audited folder's) is Harvey's, not git's.
      : notRead("refused", `${ownRepositoryRefusalKind(error) === undefined ? "git refused to read the target" : "the history was not read"}: ${gitRefusalSummary(refusal, target)}`);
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
  let parsed: ReturnType<typeof parseCommits>;
  try {
    const output = runClientGit(target, ["log", `-n${examined}`, "--format=tformat:%H%x00%ct%x00%an%x00%ae%x00%cn%x00%ce%x00%B%x00", "HEAD", ...scope], { maxBuffer: READ_LIMIT, timeout: TIME_LIMIT_MS });
    parsed = parseCommits(output, examined, messageLimit, totalLimit);
  } catch (error) {
    return notRead("unreadable", `git could not read the commits: ${failureReason(error, target)}`);
  }
  if (!parsed) return notRead("unreadable", `git's log did not hold the ${examined} commit(s) its own count named, so the history changed during the read or its output was malformed`);

  const { commits, cut, unscanned } = parsed;
  const attributed = commits.filter((commit) => commit.attributedTools.length > 0);
  const complete = !shallow && examined === total && cut === 0 && unscanned === 0;
  const extent: HistoryExtent = { shallow, limitedToTarget, total, examined, cut, unscanned };
  const shortfall = shortfallOf(extent);
  if (attributed.length === 0 && shortfall) {
    // A passed bound wins over a shallow delivery; the reason names both when both hold.
    const alsoShallow = shallow ? `; the repository is also a shallow clone (${deliveredText(extent)})` : "";
    if (shortfall.kind === "capped") return notRead("capped", `${shallow ? "the delivered history" : "the history"} holds ${total} commits${limitedToTarget ? " touching the audited folder" : ""} and the audit reads the newest ${maxCommits}${alsoShallow}`, examined);
    if (shortfall.kind === "scan-limit") return notRead("scan-limit", `${cut + unscanned} commit message(s) passed the audit's scan bound (${cut} cut to ${messageLimit} characters, ${unscanned} not scanned past ${totalLimit} characters in all)${alsoShallow}`, examined);
    return notRead("shallow", `the repository is a shallow clone: ${deliveredText(extent)}, so older history was not available to read`, examined);
  }
  const byTool: Record<string, number> = {};
  for (const commit of attributed) for (const tool of commit.attributedTools) byTool[tool] = (byTool[tool] ?? 0) + 1;
  const window = commits.filter((commit) => commit.time >= windowStart);
  const attributedWindow = window.filter((commit) => commit.attributedTools.length > 0);
  const listed = attributedWindow.length > 0 ? windowedFiles(target, window, limitedToTarget) : { files: [] };
  return {
    outcome: "read",
    commitsExamined: examined,
    commitsTotal: total,
    complete,
    shallow,
    limitedToTarget,
    messagesCut: cut,
    messagesUnscanned: unscanned,
    messageScanLimit: messageLimit,
    totalScanLimit: totalLimit,
    attributedCommits: attributed.length,
    byTool,
    windowCommits: window.length,
    attributedWindowCommits: attributedWindow.length,
    automationCommits: commits.filter((commit) => commit.automation && commit.attributedTools.length === 0).length,
    ...listed,
  };
}

interface HistoryExtent {
  shallow: boolean;
  limitedToTarget: boolean;
  /** The commits git counted (those touching the target folder, for a folder inside a larger repository). */
  total: number;
  examined: number;
  cut: number;
  unscanned: number;
}

/** What the commit count is, truthfully: git counts only the commits that touch the audited folder when the target is a folder. */
const deliveredText = (extent: Pick<HistoryExtent, "limitedToTarget" | "total">): string =>
  extent.limitedToTarget ? `only ${extent.total} of the delivered commit(s) touch the audited folder` : `only ${extent.total} commit(s) delivered`;

/**
 * What a read short of whole lacks and why, in words for a row's title and reason (undefined when it was read whole): the one
 * decision both the nothing-found and the found halves use. A passed read bound (the commit cap, a scan bound) is a step that
 * did not run to its end and always wins over a shallow delivery, which alone is listed as not assessed in this run; when both
 * hold, the text names both.
 */
function shortfallOf(extent: HistoryExtent): { cause: string; shallowOnly: boolean; kind: "shallow" | "capped" | "scan-limit" } | undefined {
  const capped = extent.examined < extent.total;
  const scanned = extent.cut + extent.unscanned > 0;
  if (!extent.shallow && !capped && !scanned) return undefined;
  const bounds = [
    ...(capped ? [`the read stopped at the newest ${extent.examined} of ${extent.total} commits${extent.limitedToTarget ? " touching the audited folder" : ""}`] : []),
    ...(scanned ? ["the message scan stopped at its bound"] : []),
  ];
  const cause = [...(extent.shallow ? [`the repository is a shallow clone, ${deliveredText(extent)}`] : []), ...bounds].join("; ");
  return { cause, shallowOnly: extent.shallow && bounds.length === 0, kind: capped ? "capped" : scanned ? "scan-limit" : "shallow" };
}

/** The shortfall of a history that was read; see shortfallOf. */
export function historyShortfall(history: Extract<AiAuthorshipHistory, { outcome: "read" }>): { cause: string; shallowOnly: boolean } | undefined {
  if (history.complete) return undefined;
  return shortfallOf({ shallow: history.shallow, limitedToTarget: history.limitedToTarget, total: history.commitsTotal, examined: history.commitsExamined, cut: history.messagesCut, unscanned: history.messagesUnscanned });
}

/** The part of the history's scope a row states. */
function scopeText(history: Extract<AiAuthorshipHistory, { outcome: "read" }>): string {
  const of = history.limitedToTarget ? "the commits that touch this target folder" : "every commit reachable from the delivered HEAD";
  const cuts = history.messagesCut + history.messagesUnscanned > 0 ? `; ${history.messagesCut} message(s) cut to ${history.messageScanLimit} characters and ${history.messagesUnscanned} not scanned past the ${history.totalScanLimit}-character total bound` : "";
  if (history.complete) return `${history.commitsExamined} commit(s) examined: ${of}`;
  const whys = [...(history.shallow ? ["a shallow clone: older history was not delivered"] : []), ...(history.commitsExamined < history.commitsTotal ? [`the newest ${history.commitsExamined}`] : [])];
  const why = whys.length > 0 ? whys.join("; ") : "a scan bound";
  return `${history.commitsExamined} of ${history.commitsTotal} commit(s) examined (${why}${cuts}): ${of}`;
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
export function reconcileAiProvenance(vitalsFiles: readonly string[], history: AiAuthorshipHistory): AiProvenanceReconciliation {
  const fromHistory = history.outcome === "read" ? (history.files ?? []).map((entry) => entry.file) : [];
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
export function aiAuthorshipFinding(history: AiAuthorshipHistory, provenance: AiProvenanceReconciliation): Finding {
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
  if (history.outcome === "not-read") {
    // A shallow clone is a delivery shape: the history that was delivered is short, and the row lists the item as not assessed
    // in this run (operator ruling 2026-12-18). A history that fails to read, passes a bound or is absent did not run.
    const shallow = history.cause === "shallow";
    return {
      ...base,
      coverageClass: shallow ? "optional-scope" : "core-not-run",
      title: shallow ? "M3 AI authorship not assessed: the repository is a shallow clone" : "M3 AI authorship was not read from git history",
      confidence: "N/A",
      evidence: `AI authorship from git history: ${shallow ? "not assessed in this run" : "not read"}; ${history.commitsExamined} commit(s) examined. Why: ${history.reason}.\n${reconciliation}`,
      impact: "Whether the delivered history carries AI attribution is not known from this run, so the AI-authored share of the code is unassessed; this is not a finding that no AI tool was used.",
      fix: ["no-git", "no-commits", "shallow"].includes(history.cause)
        ? "Deliver the full git history (a clone with its .git directory, not a shallow clone or an archive export) and re-run M3."
        : "Re-run M3 where git can read the target's history within the audit's bounds (the reason above says which one stopped it).",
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
  const shortfall = historyShortfall(history);
  const shallowOnly = shortfall?.shallowOnly === true;
  const window = `${history.attributedWindowCommits} of ${history.windowCommits} commit(s) in the last ${AI_WINDOW_DAYS} days`;
  const files = history.files === undefined
    ? `the files of those window commits were not listed (${history.filesNote})`
    : `${history.files.length} file(s) have at least ${Math.round(AI_SHARE_THRESHOLD * 100)}% of their changes in the last ${AI_WINDOW_DAYS} days attributed (${window} are attributed)${history.filesNote ? `; ${history.filesNote}` : ""}`;
  return {
    ...base,
    // An attributed result over a history that was not delivered whole is a lower bound over part of it.
    // A shallow history that was otherwise read whole is listed as not assessed in this run; one that also passed a bound did not run.
    coverageClass: history.complete ? "method-limit" : shallowOnly ? "optional-scope" : "core-not-run",
    title: `M3 AI authorship: ${history.attributedCommits} of ${history.commitsExamined} examined commit(s) carry AI attribution${shortfall ? ` (a lower bound: ${shortfall.cause})` : ""}`,
    confidence: "Confirmed",
    evidence: `AI authorship from git history: ${history.complete ? "read in full" : shallowOnly ? "read in part (a shallow clone: what was found is a lower bound over the commits delivered)" : "read in part"}; ${counted} ${history.attributedCommits} commit(s) carry AI attribution (${toolList(history.byTool)}; a commit naming two tools counts under each); ${files}. ${METHOD_LIMIT}${history.automationCommits > 0 ? `\nAutomation that is no AI coding tool wrote or co-wrote ${history.automationCommits} commit(s); they are not counted.` : ""}\n${reconciliation}`,
    impact: "AI-authored code under heavy iteration is the highest-likelihood home for looks-right-isn't bugs; the AI-authored high-churn rows of this module are drawn from these files.",
    fix: history.complete ? "Human-review the files named by the AI-authored high-churn rows; add tests before the next AI-assisted change." : shallowOnly ? "Deliver the full git history and re-run M3 so the whole history is read." : "Re-run M3 on a history within the audit's read bounds (and, where the clone is shallow, with its full history) so the whole history is read.",
  };
}
