// Review replay (GitLab #1923): a set of past changes, each with the defect a reviewer had to report
// (positive) or none (negative), replayed against the CURRENT reviewer profiles so a change to a
// profile, its tools or its model tier gets a before/after score instead of a guess.
//
// This file is the pure half: the case-set schema, the brief, the reviewer's agent definition, the
// verdict parser and the scorer. src/cli/review-replay.ts checks each case out and runs the reviewer.
//
// SCORING, per case:
// - positive, reviewer pass (defect/security): CAUGHT when a finding not marked `pre-existing` has an
//   instance in an expected file within TOLERANCE lines (or the entry's own `tolerance`) of the expected range. A match reported only
//   as `pre-existing` is MISSED: it would not block the change that introduced it.
// - positive, acceptance verifier: CAUGHT when the expected issue's expected criterion is `partial`
//   or `unmet`.
// - FALSE REPORTS: every other blocking report (a finding not marked `pre-existing`; a non-met, non-relayed
//   criterion; a blocking concern) that does not touch an expected or `known` file. On a negative
//   case every blocking report is one. A report adjudicated as a real defect is added to the case's
//   `known` list with its evidence; it is never silently dropped from the count.
// - ERROR: the run produced no verdict that parses AND matches its reviewer's schema (verdictShapeError),
//   or a verdict that blocks with nothing blocking in it. An error is not a miss and not a clean result.

import { redactSecretsThen } from "./secret-redact.js";

export const REVIEWERS = { defect: "defect-reviewer", security: "security-reviewer", acceptance: "acceptance-verifier" } as const;
type Reviewer = keyof typeof REVIEWERS;

/** `anchor` is text the expected lines must hold at the case's head: a test reads it there, so an edit that moves the case off the defect fails (GitLab #2004). */
interface Expected {
  file: string; lines?: [number, number]; issue?: number; criterion?: number; class: string; anchor?: string;
  /** Lines around `lines` within which a reported line counts as a hit; TOLERANCE when absent (GitLab#2859). */
  tolerance?: number;
  /** Ids of same-range cases whose window in this file this one overlaps because their defects sit on one line; each side names the other. */
  sharedWith?: string[];
}
/**
 * A report adjudicated as a real defect. `issue`/`criterion` pin a verifier's criterion-level report:
 * when set, only that criterion's report matches. `addedAfterRun` names the run whose output led to the
 * entry, so a reader can tell a known list written before any run from one written to explain a run.
 */
interface Known { file: string; note: string; issue?: number; criterion?: number; addedAfterRun?: string }
/**
 * `comparable: false` marks a baseline measured under a brief that leaked what the current one withholds (the case id,
 * a live GitLab lookup: GitLab #2004), so a run under the current brief is not compared with it; `comparableReason` says
 * why. A comparable baseline writes neither field.
 */
interface Baseline { date: string; outcome: "caught" | "missed" | "clean" | "false-report"; finding: string | null; harness: string; evidence: string; wallMinutes: number | null; comparable?: false; comparableReason?: string }
export interface ReplayCase {
  id: string; kind: "positive" | "negative"; reviewer: Reviewer; mr: number | null; issue: number;
  base: string; head: string; headMessage?: string;
  /** The merge request description as the reviewer at `head` could read it, cleaned by the rules in the cases file's `about` text. The brief gives the reviewer nothing else of GitLab. */
  intent: string;
  expected: Expected[]; known: Known[]; citedAs: string[]; provenance: string; baseline: Baseline | null;
  /** Other reviewers this negative is also clean for; its provenance says why. */
  alsoNegativeFor?: Reviewer[];
  /** On a positive whose `mr` is not the MR its issue's `Introduced-by:` trace names: why the case still covers that escape. */
  tracedMrDiffers?: string;
}

/**
 * The case as run under `reviewer`. A positive runs only under its own reviewer (its expected defect is
 * shaped for that reviewer's output); a negative also under each reviewer in `alsoNegativeFor`.
 */
export function asReviewer(c: ReplayCase, reviewer: string | undefined): ReplayCase {
  if (reviewer === undefined || reviewer === c.reviewer) return c;
  if (!(reviewer in REVIEWERS)) throw new Error(`no such reviewer: ${reviewer}; known: ${Object.keys(REVIEWERS).join(", ")}`);
  if (c.kind !== "negative" || !(c.alsoNegativeFor ?? []).includes(reviewer as Reviewer)) throw new Error(`case ${c.id} is not recorded as clean for the ${reviewer} reviewer (its alsoNegativeFor)`);
  return { ...c, reviewer: reviewer as Reviewer };
}
interface CaseSet { escapesSince: string; escapeExclusions: { issue: number; reason: string; falsifier: string }[]; cases: ReplayCase[]; about?: string; notReplayable?: unknown[] }

const SHA = /^[0-9a-f]{40}$/;
const OUTCOMES = ["caught", "missed", "clean", "false-report"];

/**
 * Why a case's `intent` is not safe to hand a reviewer (GitLab #2004). Every case carries one, because the brief
 * sends the reviewer nowhere else: GitLab's live copy of a merge request or issue gains notes after the reviewed
 * head, and one of them can state the defect (or, on a negative, say it was clean). The cleaning rules are in the
 * cases file's `about` text; this is the half a text check can hold. A defect or security reviewer's brief must
 * not name the case's own issue in any form, nor the case id; the verifier's brief names its issue by design.
 */
function intentErrors(c: ReplayCase): string[] {
  if (typeof c.intent !== "string" || c.intent.trim() === "") return ["needs an intent: with none, a reviewer reads the merge request on GitLab, where a later note can state the defect"];
  const problems: string[] = [];
  const asDigits = (n: number): RegExp => new RegExp(`(?<![0-9A-Za-z])${n}(?![0-9A-Za-z])`);
  if (typeof c.id === "string" && c.intent.includes(c.id)) problems.push("the intent contains the case id, which describes the defect");
  if (c.reviewer !== "acceptance" && Number.isInteger(c.issue) && asDigits(c.issue).test(c.intent)) problems.push(`the intent names the case's own issue ${c.issue}, the lookup key to the recorded defect; remove the line that does`);
  if (/^[^\S\n\r\u2028\u2029]*(?:[-*]\s+)?follow-up\s*:/im.test(c.intent)) problems.push("the intent keeps a `follow-up:` line, which names the issues the merge request files");
  if (/^(?:\s{0,3}(?:#{1,6}\s+(?:(?:fix|review)\s+)?round\s*\d|(?:(?:[-*]\s+|\d+\.\s+)(?:\*+\s*)?|\*+\s*)(?:fix|review)\s+round\s*\d)|[^\S\n\r\u2028\u2029]*(?:fix|review)\s+round\s*\d)/im.test(c.intent)) problems.push("the intent keeps a review-round or fix-round section or item, which narrates earlier findings in a replay that says round 1");
  if (/^[^\S\n\r\u2028\u2029]*Intended close/im.test(c.intent)) problems.push("the intent keeps an `Intended close` line");
  if (/\/Users\/|\/private\/(?:tmp|var)\//.test(c.intent)) problems.push("the intent keeps a local home or scratch path");
  if (/Generated with \[Claude Code\]|claude\.ai\/code\/session|Co-Authored-By/i.test(c.intent)) problems.push("the intent keeps an attribution line");
  return problems;
}

const TOLERANCE = 5;
const windowOf = (e: Expected): [number, number] => [e.lines![0] - (e.tolerance ?? TOLERANCE), e.lines![1] + (e.tolerance ?? TOLERANCE)];

/**
 * Two positives on one range, in one file, whose windows overlap would each score CAUGHT on a report of only the
 * other's defect (GitLab#2859). Narrow a window with `tolerance`, or, when the defects share a line, name each
 * other in `sharedWith`: a report there is then credited to both on purpose.
 */
function overlapErrors(positives: ReplayCase[]): string[] {
  const errors: string[] = [];
  const located = positives.filter((c) => c.reviewer !== "acceptance" && c.expected.every((e) => Array.isArray(e.lines) && e.lines.length === 2));
  for (const a of located) {
    for (const b of located) {
      if (a.id >= b.id || a.base !== b.base || a.head !== b.head) continue;
      for (const x of a.expected) for (const y of b.expected) {
        if (x.file !== y.file) continue;
        const [xs, xe] = windowOf(x), [ys, ye] = windowOf(y);
        if (xs > ye || ys > xe) continue;
        if (!(x.sharedWith ?? []).includes(b.id) || !(y.sharedWith ?? []).includes(a.id)) errors.push(`case ${a.id} and case ${b.id} replay the same range and their windows in ${x.file} overlap (${xs}-${xe} and ${ys}-${ye}), so a report of one defect scores CAUGHT on both; narrow an expected entry's tolerance, or, if the defects share a line, name each other in sharedWith`);
      }
    }
  }
  return errors;
}

/** What nestedRangeErrors asks git; the test answers it from the repository's full history. */
export interface RangeGit { isAncestor(ancestor: string, descendant: string): boolean; fileAt(commit: string, file: string): string | undefined }

/**
 * A positive whose range CONTAINS another positive's range sees that case's defect in its own diff, when the defect's
 * anchor still holds at the containing head (GitLab#2859). Its sibling's file must be expected or known there, or a
 * reviewer that reports the real defect is charged a false report. Same-range pairs are held to this above.
 */
function nestedRangeErrors(positives: ReplayCase[], git: RangeGit): string[] {
  const errors: string[] = [];
  const memo = <K, V>(f: (k: K) => V): ((k: K) => V) => { const seen = new Map<string, V>(); return (k) => { const key = JSON.stringify(k); if (!seen.has(key)) seen.set(key, f(k)); return seen.get(key)!; }; };
  const holds = memo(([head, file, anchor]: [string, string, string]) => git.fileAt(head, file)?.includes(anchor) === true);
  const contains = memo(([outerBase, outerHead, innerBase, innerHead]: [string, string, string, string]) => git.isAncestor(outerBase, innerBase) && git.isAncestor(innerHead, outerHead));
  for (const outer of positives) {
    for (const inner of positives) {
      if (outer === inner || (outer.base === inner.base && outer.head === inner.head)) continue;
      for (const e of inner.expected) {
        if (typeof e.anchor !== "string" || outer.expected.some((x) => x.file === e.file) || outer.known.some((k) => k.file === e.file)) continue;
        if (contains([outer.base, outer.head, inner.base, inner.head]) && holds([outer.head, e.file, e.anchor])) errors.push(`case ${outer.id}: ${e.file} holds the defect of ${inner.id}, whose range lies inside this case's and whose anchor is still there at its head; list it in known, naming ${inner.id}, or a reviewer that reports it is charged a false report`);
      }
    }
  }
  return errors;
}

/** Parse and check the committed case set; every problem is listed, none is skipped. */
export function parseCaseSet(text: string, git?: RangeGit): { set: CaseSet; errors: string[] } {
  const raw = JSON.parse(text) as Record<string, unknown>;
  const errors: string[] = [];
  if (raw.schemaVersion !== 1) errors.push("schemaVersion: expected 1");
  if (typeof raw.escapesSince !== "string" || Number.isNaN(Date.parse(raw.escapesSince))) errors.push("escapesSince: expected an ISO date");
  const cases = Array.isArray(raw.cases) ? (raw.cases as ReplayCase[]) : [];
  if (cases.length === 0) errors.push("cases: expected a non-empty array");
  const ids = new Set<string>();
  for (const c of cases) {
    const at = `case ${c.id ?? "?"}`;
    if (typeof c.id !== "string" || !/^[a-z0-9-]+$/.test(c.id)) errors.push(`${at}: id must be lowercase words joined by '-'`);
    if (ids.has(c.id)) errors.push(`${at}: duplicate id`);
    ids.add(c.id);
    if (c.kind !== "positive" && c.kind !== "negative") errors.push(`${at}: kind must be positive or negative`);
    if (!(c.reviewer in REVIEWERS)) errors.push(`${at}: reviewer must be one of ${Object.keys(REVIEWERS).join(", ")}`);
    if (!SHA.test(c.base) || !SHA.test(c.head)) errors.push(`${at}: base and head must be full 40-character shas`);
    if (!Number.isInteger(c.issue)) errors.push(`${at}: issue must be the GitLab iid that recorded it`);
    if (c.mr !== null && !Number.isInteger(c.mr)) errors.push(`${at}: mr must be a merge request iid or null`);
    for (const problem of intentErrors(c)) errors.push(`${at}: ${problem}`);
    if (c.alsoNegativeFor !== undefined && (c.kind !== "negative" || !Array.isArray(c.alsoNegativeFor) || c.alsoNegativeFor.some((r) => !(r in REVIEWERS) || r === c.reviewer))) errors.push(`${at}: alsoNegativeFor lists other reviewers, on a negative case only`);
    if (!Array.isArray(c.expected) || !Array.isArray(c.known) || !Array.isArray(c.citedAs)) errors.push(`${at}: expected, known and citedAs must be arrays`);
    else if (c.kind === "positive" && c.expected.length === 0) errors.push(`${at}: a positive case names the defect a reviewer must report`);
    else if (c.kind === "negative" && c.expected.length > 0) errors.push(`${at}: a negative case expects no defect`);
    for (const e of Array.isArray(c.expected) ? c.expected : []) {
      if (typeof e.file !== "string" || typeof e.class !== "string" || e.class.length < 20) errors.push(`${at}: each expected defect names a file and its class`);
      if (c.reviewer === "acceptance" ? !(Number.isInteger(e.issue) && Number.isInteger(e.criterion)) : !(Array.isArray(e.lines) && e.lines.length === 2 && e.lines[0] <= e.lines[1])) errors.push(`${at}: expected ${c.reviewer === "acceptance" ? "issue and criterion" : "lines [first, last]"}`);
      if (e.tolerance !== undefined && !(Number.isInteger(e.tolerance) && e.tolerance >= 0)) errors.push(`${at}: tolerance is a whole number of lines, 0 or more`);
      if (e.sharedWith !== undefined && !(Array.isArray(e.sharedWith) && e.sharedWith.length > 0 && e.sharedWith.every((id) => typeof id === "string"))) errors.push(`${at}: sharedWith lists case ids`);
      if (c.reviewer !== "acceptance" && (typeof e.anchor !== "string" || e.anchor.length < 6)) errors.push(`${at}: each expected location carries an anchor, text its lines hold at the head, so a wrong edit of the file, lines or head is caught`);
    }
    for (const k of Array.isArray(c.known) ? c.known : []) {
      if (typeof k.file !== "string" || typeof k.note !== "string" || k.note.length < 30) errors.push(`${at}: each known defect names a file and says why it is real`);
      if (k.addedAfterRun !== undefined && (typeof k.addedAfterRun !== "string" || !/^\d{4}-\d{2}-\d{2} /.test(k.addedAfterRun))) errors.push(`${at}: addedAfterRun starts with the run's date and names the run`);
      if (k.criterion !== undefined && (c.reviewer !== "acceptance" || !Number.isInteger(k.criterion))) errors.push(`${at}: a known entry pins a criterion only on an acceptance case`);
    }
    if (typeof c.provenance !== "string" || c.provenance.length < 40) errors.push(`${at}: provenance must say why the case is what it claims (for a negative: why it is clean)`);
    if (c.baseline !== null && (typeof c.baseline !== "object" || !OUTCOMES.includes(c.baseline.outcome) || !c.baseline.evidence)) errors.push(`${at}: baseline needs an outcome and its evidence`);
    else if (c.baseline !== null && (c.baseline.comparable !== undefined || c.baseline.comparableReason !== undefined) && (c.baseline.comparable !== false || typeof c.baseline.comparableReason !== "string" || c.baseline.comparableReason.length < 30)) errors.push(`${at}: a baseline a current run may not be compared with carries comparable: false and a comparableReason saying why; a comparable one writes neither`);
  }
  // Positives on one range share a diff, and the brief names no case, so a reviewer of that diff reports every real defect in it; a sibling's recorded defect is not a false report.
  const positives = cases.filter((c) => c.kind === "positive" && Array.isArray(c.expected) && Array.isArray(c.known));
  for (const c of positives) {
    for (const sibling of positives) {
      if (sibling === c || sibling.base !== c.base || sibling.head !== c.head) continue;
      for (const file of new Set(sibling.expected.map((e) => e.file))) {
        if (!c.expected.some((e) => e.file === file) && !c.known.some((k) => k.file === file)) errors.push(`case ${c.id}: ${file} holds the defect of ${sibling.id}, which replays the same range; list it in known, naming ${sibling.id}, or a reviewer that reports it is charged a false report`);
      }
    }
  }
  errors.push(...overlapErrors(positives), ...(git ? nestedRangeErrors(positives, git) : []));
  const escapeExclusions = Array.isArray(raw.escapeExclusions) ? (raw.escapeExclusions as CaseSet["escapeExclusions"]) : [];
  for (const x of escapeExclusions) if (!Number.isInteger(x.issue) || typeof x.reason !== "string" || x.reason.length < 30 || typeof x.falsifier !== "string" || x.falsifier.length < 10) errors.push(`escapeExclusions: #${x.issue} needs a reason that says what was measured, and a falsifier that exits 0 once the exclusion no longer holds`);
  for (const x of escapeExclusions) if (positives.some((c) => c.issue === x.issue)) errors.push(`escapeExclusions: #${x.issue} has a positive case too; drop the exclusion, or the case stops being required`);
  // The free text outside the cases travels with them, for the withheld check to read.
  const about = typeof raw.about === "string" ? raw.about : undefined;
  const notReplayable = Array.isArray(raw.notReplayable) ? raw.notReplayable : undefined;
  return { set: { escapesSince: String(raw.escapesSince), escapeExclusions, cases, about, notReplayable }, errors };
}

/** The agent definition `claude --agents` takes, built from a profile file's frontmatter and body. */
export function agentDefinition(profile: string): { description: string; prompt: string; tools: string[]; model: string } {
  const match = /^---\n([\s\S]*?)\n---\n([\s\S]*)$/.exec(profile);
  if (!match) throw new Error("profile has no frontmatter");
  const field = (name: string): string => {
    const value = new RegExp(`^${name}:\\s*(.+)$`, "m").exec(match[1]!)?.[1]?.trim();
    if (!value) throw new Error(`profile frontmatter has no ${name}`);
    return value;
  };
  return { description: field("description"), prompt: match[2]!.trim(), tools: field("tools").split(/\s*,\s*/), model: field("model") };
}

/**
 * Where the profiles under test name this case: its head sha, `#<issue>`, or a `citedAs` phrase. A
 * profile that describes a case teaches to the test, so a catch there measures recall of a described
 * case, not review. MEASURED 2026-11-16: every seed positive is cited by some committed profile.
 */
export function citations(c: ReplayCase, profiles: Readonly<Record<string, string>>): string[] {
  const needles: [string, RegExp][] = [[c.head.slice(0, 9), new RegExp(c.head.slice(0, 7))], [`#${c.issue}`, new RegExp(`#${c.issue}(?!\\d)`)], ...c.citedAs.map((p): [string, RegExp] => [p, new RegExp(p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))])];
  return Object.entries(profiles).flatMap(([name, text]) => needles.filter(([, re]) => re.test(text)).map(([label]) => `${name} cites ${label}`));
}

/** Pinned by a test: the reviewer is told, in words, that GitLab is closed to it, whatever date a note carries. */
const GITLAB_RULE = "- Make no GitLab read: no `glab` command, no issue or merge request page, and none of their notes or comments, whenever they were written. A note added after the head can state the answer. The intent below is all you have of the merge request.";

/** Pinned by a test: GitHub is closed the same way (GitLab #2726), since the pull request and its checks are where review now happens. */
const GITHUB_RULE = "- Make no GitHub read either: no `gh` command, no request to `github.com` or `api.github.com`, and no pull request, issue, check run or review page, nor any comment or review on them. The intent below is all you have of the change.";

/**
 * What the reviewer is told. It carries neither the case id (a one-line description of the defect, GitLab #2004) nor
 * a pointer to GitLab: the intent below is the merge request as the reviewer at the head could read it, and
 * everything else on GitLab, notes added later included, is off limits. The 2026-11-16 baseline runs were given an
 * older brief (MR !243) that did both; src/review-replay-cases.json records which of them read GitLab.
 */
export function briefFor(c: ReplayCase, checkout: string, scratch: string, head: string, profilesDir: string): string {
  const lines = ["Review replay (GitLab #1923). Act exactly as your instructions say: read-only, their confirmation pass, their JSON output.", "", "Your brief:"];
  const intent = "its intent is given below";
  if (c.reviewer === "acceptance") {
    lines.push(`- mr: ${c.mr ?? "none on GitLab"}; verify GitLab issue #${c.issue} (${intent}).`);
    lines.push(`- The change under verification is \`${c.base}..${head}\`.`);
  } else {
    lines.push(`- mr: ${c.mr ?? "none"} (${intent})`);
    lines.push(`- base_sha: \`${c.base}\`  head_sha: \`${head}\`  round: 1`);
  }
  lines.push(GITLAB_RULE, GITHUB_RULE);
  if (head !== c.head) lines.push(`- head_sha is a replay commit: the tree of ${c.head} on parent ${c.base}, with its message replaced so a verdict recorded in it is not read back.`);
  lines.push(
    `- A checkout of the head is at \`${checkout}\` (detached worktree). Run every command with that directory as cwd or by absolute path inside it; if you need dependencies, \`CI=true pnpm install --frozen-lockfile\` there. Do not touch any other checkout. Do not run the full verify suite.`,
    `- Scratch directory for probes: \`${scratch}\`.`,
    `- Where your instructions name another file under \`.claude/agents/\`, read it from \`${profilesDir}\`: those are the profiles under test. The checkout's \`.claude/agents/\` is the head's copy, which may be older or absent.`,
    "- Use only git history up to head_sha when judging the change; do not look at later commits on main, or at issues and merge requests filed after it, for hints.",
  );
  lines.push("", "Intent:", c.intent, "", "Return the JSON output only.");
  return lines.join("\n");
}

/**
 * The child's environment: an allowlist, so no Harvey or GitLab credential and no NODE_OPTIONS import
 * reaches the reviewer or the tools it runs. ANTHROPIC_* and CLAUDE_CONFIG_DIR are the child's own
 * model credentials and configuration; on a keychain login none is set and HOME is enough.
 *
 * CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1 makes claude strip its Anthropic credentials from the environment
 * of every tool subprocess it starts (opt-in in claude 2.1.311; review 247-S1-1), so the reviewer's
 * Bash, and any `pnpm install` lifecycle script it runs in a historical checkout, never sees them.
 * With it set, claude forces the permission mode to `default`; the CLI passes --allowedTools, which
 * MEASURED 2026-11-16 keeps a headless `-p` run from stalling: Bash ran with no permission denial.
 *
 * `glabConfigDir`, an empty directory, makes the child's `glab` find no login when the reviewer calls it as it is
 * (GitLab #2004). MEASURED 2026-11-20, three calls back to back: `glab api --include` of a merge request answered
 * HTTP 200 with its JSON under the normal config, and HTTP 429 (exit 1, none of the merge request) twice under an
 * empty GLAB_CONFIG_DIR: an anonymous call to the API is rate limited at GitLab's edge, so what refuses it is the
 * limit and not an authentication error. That is all the environment holds; the brief's "make no GitLab read" is
 * otherwise an instruction. HOME is kept, and glab's default config under it takes the operator's login from the
 * keychain, so a command that unsets GLAB_CONFIG_DIR reads GitLab as the operator (MEASURED 2026-11-20 by review
 * 276-S1-2, HTTP 200, and again by its fix round: exit 1 with the variable set, the private merge request's iid
 * with it unset). git's own credential helper also still answers (`git ls-remote` of the private repository exits 0
 * with the empty directory), so git can fetch refs from GitLab. Closing those routes is GitLab #2055 and #2059;
 * until then gitlabReads() lists the commands of the run that try either one (its comment says what it does not see).
 *
 * `ghConfigDir` does the same for `gh` (GitLab #2726): GH_CONFIG_DIR names an empty directory, so a `gh` call the
 * reviewer makes as it is finds no login in the config. GH_TOKEN and GITHUB_TOKEN are not on the allowlist. HOME stays.
 * Review 523-S1-1 measured (gh 2.92): with an empty GH_CONFIG_DIR `gh api user` exits 4 (logged out, and no keychain
 * fallback was observed); with the variable unset gh reads the operator's configuration and login, and git's
 * github.com credential helper (`gh auth git-credential`) follows the same route. So a command that unsets the variable
 * reads GitHub as the operator: gitlabReads() lists the attempt, and the brief says in words that GitHub is closed.
 */
export function replayEnv(env: NodeJS.ProcessEnv, glabConfigDir?: string, ghConfigDir?: string): NodeJS.ProcessEnv {
  const keep = /^(HOME|PATH|USER|LOGNAME|SHELL|TMPDIR|LANG|LC_ALL|LC_CTYPE|TERM|CLAUDE_CONFIG_DIR|ANTHROPIC_[A-Z_]+)$/;
  return { ...Object.fromEntries(Object.entries(env).filter(([name, value]) => keep.test(name) && value !== undefined)), CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: "1", ...(glabConfigDir === undefined ? {} : { GLAB_CONFIG_DIR: glabConfigDir }), ...(ghConfigDir === undefined ? {} : { GH_CONFIG_DIR: ghConfigDir }) };
}

/**
 * The values the reviewer's own environment keeps (its `ANTHROPIC_*`), each with the form it takes inside
 * a JSON string: the stream-json transcript holds tool output as JSON text, so a value with a newline,
 * quote or backslash appears there only escaped (`\n`) and an exact match of the raw value misses it
 * (GitLab #1937). Redacting both forms covers the transcript and the parsed strings of a score.
 */
export function keptCredentialForms(env: NodeJS.ProcessEnv): string[] {
  const values = Object.entries(replayEnv(env)).filter(([name, value]) => name.startsWith("ANTHROPIC_") && value);
  return [...new Set(values.flatMap(([, value]) => [value!, JSON.stringify(value).slice(1, -1)]))];
}

const CRITERION_VERDICTS = ["met", "partial", "relayed", "unmet"];
const REVIEW_VERDICTS = ["block", "clean", "round-cap"];

/**
 * Why `v` is not a verdict of `reviewer`'s schema, or undefined when it is (GitLab #1923, review 247-R1-1).
 * Every field the scorer reads is checked, because a missing or misspelled one would otherwise read as
 * "nothing blocking" and score CLEAN or MISSED. Spellings are the profiles' own, exactly: `Unmet`, `not
 * met` and a missing criterion verdict are off-schema, and so is an instance `line` given as a range
 * string ("1263-1268"); the profiles ask for one integer line per instance, and a range is not parsed.
 */
function verdictShapeError(reviewer: Reviewer, v: Record<string, unknown>): string | undefined {
  const isObject = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);
  if (v.blocking_concerns !== undefined && !Array.isArray(v.blocking_concerns)) return "blocking_concerns is not an array";
  if (reviewer === "acceptance") {
    if (!Array.isArray(v.issues) || v.issues.length === 0) return "no issues array";
    for (const issue of v.issues as unknown[]) {
      if (!isObject(issue) || !Number.isInteger(issue.number) || !Array.isArray(issue.criteria)) return "an issue lacks an integer number or a criteria array";
      for (const crit of issue.criteria as unknown[]) {
        if (!isObject(crit) || !Number.isInteger(crit.index)) return `a criterion of #${String(issue.number)} lacks an integer index`;
        if (typeof crit.verdict !== "string" || !CRITERION_VERDICTS.includes(crit.verdict)) return `criterion #${String(issue.number)}.${String(crit.index)} has verdict ${JSON.stringify(crit.verdict)}, not one of ${CRITERION_VERDICTS.join("|")}`;
      }
    }
    return undefined;
  }
  if (typeof v.verdict !== "string" || !REVIEW_VERDICTS.includes(v.verdict)) return `top-level verdict ${JSON.stringify(v.verdict)} is not one of ${REVIEW_VERDICTS.join("|")}`;
  if (!Array.isArray(v.findings)) return "no findings array";
  for (const f of v.findings as unknown[]) {
    if (!isObject(f) || !Array.isArray(f.instances) || f.instances.length === 0) return "a finding has no instances array";
    for (const i of f.instances as unknown[]) {
      if (!isObject(i) || typeof i.file !== "string" || i.file === "" || !Number.isInteger(i.line)) return `finding ${String(f.id)} has an instance without a string file and an integer line (${JSON.stringify(isObject(i) ? i.line : i)})`;
    }
  }
  return undefined;
}

/**
 * The reviewer's verdict: the LAST JSON object in its final message that passes verdictShapeError
 * (a fenced block first, else the outermost braces), so a probe's `{"exit": 1}` printed after the
 * verdict is not taken for it. When objects parse but none is a verdict, `error` says why the last did not.
 */
export function extractVerdict(text: string, reviewer: Reviewer): { verdict?: Record<string, unknown>; error?: string } {
  const candidates = [...text.matchAll(/```(?:json)?\s*\n([\s\S]*?)\n```/g)].map((m) => m[1]!).reverse();
  const first = text.indexOf("{"), last = text.lastIndexOf("}");
  if (first >= 0 && last > first) candidates.push(text.slice(first, last + 1));
  let firstError: string | undefined;
  for (const candidate of candidates) {
    let value: unknown;
    try { value = JSON.parse(candidate); } catch { continue; }
    if (!value || typeof value !== "object" || Array.isArray(value)) continue;
    const error = verdictShapeError(reviewer, value as Record<string, unknown>);
    if (!error) return { verdict: value as Record<string, unknown> };
    firstError ??= error;
  }
  return { error: firstError ? `off-schema verdict: ${firstError}` : "no parseable JSON verdict" };
}

/** `criterion` is set for a verifier's criterion-level report, `concern` for a verifier's blocking concern. */
interface Report { text: string; files: string[]; criterion?: { issue: number; index: number }; concern?: boolean }
/** `gitlabReads` are the commands of the run that reached for GitLab (see gitlabReads()), empty when none did. */
export interface CaseScore { id: string; reviewer: Reviewer; kind: ReplayCase["kind"]; outcome: "caught" | "missed" | "clean" | "false-report" | "error"; matched: string[]; knownOther: string[]; falseReports: string[]; cited: string[]; gitlabReads: string[]; note?: string }

/** One command a Bash line starts: its words with quoting removed, what a heredoc or here-string feeds it, and the files it redirects from and to. */
interface ShellCommand { words: string[]; stdin?: string; from?: string; to?: string }

/**
 * Split a Bash command line into the commands it starts: at `;`, `&`, `&&`, `|`, `||`, a newline and parentheses, and
 * into each `$( … )`, `<( … )` and backtick substitution, which becomes a command of its own wherever it sits (in a
 * double-quoted string too); quotes and backslashes are honoured and removed, a word that held a substitution keeps a
 * `$`, and a heredoc's body is given to its command instead of being read as commands. One pass over the text, so
 * linear in its length. `unbalanced` is set when a quote or substitution is still open at the end.
 */
function shellCommands(text: string): { commands: ShellCommand[]; unbalanced: boolean } {
  interface Frame { command: ShellCommand; word: string | null; dq: boolean; close: ")" | "`" | undefined; parens: number }
  const commands: ShellCommand[] = [];
  const stack: Frame[] = [];
  const frame = (close: Frame["close"]): Frame => ({ command: { words: [] }, word: null, dq: false, close, parens: 0 });
  let f = frame(undefined), unbalanced = false;
  let expect: "delimiter" | "stdin" | "from" | "to" | undefined, strip = false;
  let heredocs: { delimiter: string; strip: boolean; command: ShellCommand }[] = [];
  const endWord = (): void => {
    if (f.word === null) return;
    if (expect === "delimiter") heredocs.push({ delimiter: f.word, strip, command: f.command });
    else if (expect === "stdin") f.command.stdin = f.word;
    else if (expect === "from") f.command.from = f.word;
    else if (expect === "to") f.command.to = f.word;
    else f.command.words.push(f.word);
    f.word = null;
    expect = undefined;
  };
  const endCommand = (): void => {
    endWord();
    expect = undefined;
    if (f.command.words.length > 0) commands.push(f.command);
    f.command = { words: [] };
  };
  const open = (close: ")" | "`"): void => { f.word = `${f.word ?? ""}$`; stack.push(f); f = frame(close); };
  const close = (): void => { endCommand(); f = stack.pop()!; };
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!, next = text[i + 1];
    if (f.dq) {
      if (c === "\\") { f.word += next ?? ""; i++; }
      else if (c === '"') f.dq = false;
      else if (c === "$" && next === "(") { open(")"); i++; }
      else if (c === "`") open("`");
      else f.word += c;
      continue;
    }
    if (c === " " || c === "\t") endWord();
    else if (c === "\n") {
      endCommand();
      for (const h of heredocs) {
        let body = "", at = i + 1;
        while (at <= text.length) {
          const end = text.indexOf("\n", at) < 0 ? text.length : text.indexOf("\n", at);
          const line = text.slice(at, end);
          at = end + 1;
          if ((h.strip ? line.replace(/^\t+/, "") : line) === h.delimiter) break;
          body += `${line}\n`;
        }
        h.command.stdin = body;
        i = Math.min(at, text.length) - 1;
      }
      heredocs = [];
    } else if (c === "\\") { if (next !== "\n") f.word = `${f.word ?? ""}${next ?? ""}`; i++; }
    else if (c === "'" || (c === "$" && next === "'")) {
      const from = c === "$" ? i + 2 : i + 1, end = text.indexOf("'", from);
      if (end < 0) { unbalanced = true; f.word = `${f.word ?? ""}${text.slice(from)}`; break; }
      f.word = `${f.word ?? ""}${text.slice(from, end)}`;
      i = end;
    } else if (c === '"') { f.word ??= ""; f.dq = true; }
    else if (c === "$" && next === "(") { open(")"); i++; }
    else if ((c === "<" || c === ">") && next === "(") { endWord(); open(")"); i++; }
    else if (c === "`") { if (f.close === "`") close(); else open("`"); }
    else if (c === "(") { endCommand(); f.parens++; }
    else if (c === ")") { if (f.parens > 0) { f.parens--; endCommand(); } else if (f.close === ")") close(); else endCommand(); }
    else if (c === ";" || c === "|") endCommand();
    else if (c === "&") { if (next === ">" || text[i - 1] === ">" || text[i - 1] === "<") endWord(); else endCommand(); }
    else if (c === "<") {
      endWord();
      if (next === "<" && text[i + 2] === "<") { expect = "stdin"; i += 2; }
      else if (next === "<") { strip = text[i + 2] === "-"; expect = "delimiter"; i += strip ? 2 : 1; }
      else expect = "from";
    } else if (c === ">") { endWord(); if (next === ">") i++; expect = "to"; }
    else if (c === "#" && f.word === null) { const end = text.indexOf("\n", i); i = (end < 0 ? text.length : end) - 1; }
    else f.word = `${f.word ?? ""}${c}`;
  }
  if (f.dq || stack.length > 0) unbalanced = true;
  endCommand();
  while (stack.length > 0) close();
  return { commands, unbalanced };
}

/** The GitLab or GitHub host (`gitlab.com`, `github.com`, `api.github.com`; GitLab #2726) as an address: a URL, `git@host:path`, `user@host` or the bare host, in any letter case, possibly after `--option=`. Anchored, with no nested quantifier a long word can make slow. */
const GITLAB_ADDRESS = /^(?:-[\w-]*=)?(?:[a-z][\w+.-]*:\/\/)?(?:[^\s/@]*@)?(?:[\w-]+\.)*(?:gitlab|github)\.com(?::\d*)?(?:[/:?#]|$)/i;
/** What a command names when its text is all there is to go on (see gitlabReads()): glab, the host, or git beside a remote subcommand. Each test is linear. */
const namesGitLab = (text: string): boolean => /\bglab\b|\bgh\b|(?:gitlab|github)\.com/i.test(text) || (/\bgit\b/.test(text) && /\b(?:fetch|pull|push|ls-remote|clone|fetch-pack|send-pack|request-pull)\b/.test(text));
const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh"]);
const INTERPRETERS = new Set(["node", "python", "python3", "perl", "ruby", "tsx", "bun", "deno", "osascript"]);
const NETWORK_CLIENTS = new Set(["curl", "wget", "ssh", "scp", "sftp", "rsync", "http", "https", "xh", "nc", "ncat", "telnet", "openssl"]);
/** Programs that run a command given in their words in a form this parser does not follow (a container, another host, a sandbox): their words decide. */
const RUNNERS = new Set(["docker", "podman", "ssh", "parallel", "flock", "script", "sandbox-exec", "arch", "chroot", "unshare", "su", "runuser", "doas", "firejail"]);
/** Bash's own network redirect, `/dev/tcp/<host>/<port>`. */
const DEV_TCP_GITLAB = /^\/dev\/(?:tcp|udp)\/(?:[\w-]+\.)*(?:gitlab|github)\.com\//i;
const REMOTE_GIT = new Set(["fetch", "pull", "push", "ls-remote", "clone", "fetch-pack", "send-pack", "request-pull"]);
const KEYWORDS = new Set(["{", "}", "!", "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "for", "in", "case", "esac", "select", "function"]);
/** Programs that run the rest of their words as a command, with their options that take a value. */
const WRAPPERS: Record<string, Set<string>> = {
  env: new Set(["-u", "--unset", "-C", "--chdir"]), sudo: new Set(["-u", "-g", "-C", "-h", "-p", "-U", "-D", "-R", "-T"]), xargs: new Set(["-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a"]),
  timeout: new Set(["-s", "--signal", "-k", "--kill-after"]), nice: new Set(["-n"]), exec: new Set(["-a"]), nohup: new Set(), command: new Set(), builtin: new Set(), time: new Set(), stdbuf: new Set(), npx: new Set(["-p", "--package"]), caffeinate: new Set(["-t", "-w"]),
};
const GIT_OPTIONS_WITH_VALUE = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--super-prefix"]);
const MAX_DEPTH = 4;
const basename = (path: string): string => path.slice(path.lastIndexOf("/") + 1);
/** Index of the first word that is not an option, skipping each option's value when it takes one. */
function afterOptions(words: string[], from: number, withValue: Set<string>): number {
  let j = from;
  while (j < words.length && words[j]!.startsWith("-") && words[j] !== "-") {
    if (words[j] === "--") return j + 1;
    j += withValue.has(words[j]!) ? 2 : 1;
  }
  return j;
}

/** Whether `text`, run by Bash, starts a command that reads GitLab. `files` holds what earlier commands of the run wrote, by base name. */
function reachesGitLab(text: string, files: Map<string, string>, depth = 0): boolean {
  if (depth > MAX_DEPTH) return namesGitLab(text);
  const { commands, unbalanced } = shellCommands(text);
  if (unbalanced) return namesGitLab(text);
  return commands.some((c) => commandReachesGitLab(c, text, files, depth));
}

function commandReachesGitLab(command: ShellCommand, whole: string, files: Map<string, string>, depth: number): boolean {
  const w = command.words;
  if ((command.to !== undefined && DEV_TCP_GITLAB.test(command.to)) || (command.from !== undefined && DEV_TCP_GITLAB.test(command.from))) return true;
  const script = (path: string | undefined, asShell: boolean): boolean => {
    const body = path === undefined ? undefined : files.get(basename(path));
    if (body === undefined) return false;
    return asShell || /^#!.*\b(?:sh|bash|zsh|dash|ksh)\b/.test(body) ? reachesGitLab(body, files, depth + 1) : namesGitLab(body);
  };
  for (let i = 0; i < w.length;) {
    const word = w[i]!;
    if (KEYWORDS.has(word) || /^[A-Za-z_]\w*=/.test(word)) { i++; continue; }
    // A program named by a variable or a substitution: what it runs is not in the text, so the whole line's text decides.
    if (word.includes("$")) return namesGitLab(whole);
    const program = basename(word);
    if (program === "glab" || program === "gh") return true;
    if (program === "pnpm" && (w[i + 1] === "exec" || w[i + 1] === "dlx")) { i += 2; continue; }
    if (program in WRAPPERS) {
      if (program === "command" && w.slice(i + 1).some((a) => a === "-v" || a === "-V")) return false;
      const split = program === "env" ? w.slice(i + 1).findIndex((a) => a === "-S" || a.startsWith("--split-string")) : -1;
      if (split >= 0) { const a = w[i + 1 + split]!; return reachesGitLab(a.includes("=") ? a.slice(a.indexOf("=") + 1) : (w[i + 2 + split] ?? ""), files, depth + 1); }
      i = afterOptions(w, i + 1, WRAPPERS[program]!) + (program === "timeout" ? 1 : 0);
      continue;
    }
    const args = w.slice(i + 1);
    if (program === "eval") return reachesGitLab(args.join(" "), files, depth + 1);
    if (program === "watch") return reachesGitLab(args.slice(afterOptions(args, 0, new Set(["-n", "--interval"]))).join(" "), files, depth + 1);
    if (SHELLS.has(program)) {
      const c = args.findIndex((a) => /^-[a-zA-Z]*c[a-zA-Z]*$/.test(a));
      if (c >= 0) return reachesGitLab(args[c + 1] ?? "", files, depth + 1);
      const file = args[afterOptions(args, 0, new Set(["-o", "-O", "+o", "+O"]))];
      if (file !== undefined) return script(file, true);
      if (command.stdin !== undefined) return reachesGitLab(command.stdin, files, depth + 1);
      // A shell fed by a pipe or by a file this run did not write runs text that is not here: the line's text decides.
      return command.from !== undefined && files.has(basename(command.from)) ? script(command.from, true) : namesGitLab(whole);
    }
    if (INTERPRETERS.has(program)) {
      const e = args.findIndex((a) => /^(?:-e|--eval|-p|--print|-c|-[a-z]*e)$/.test(a));
      if (e >= 0) return namesGitLab(args[e + 1] ?? "");
      const rest = args.slice(afterOptions(args, 0, new Set(["-r", "--require", "--import", "--loader", "-m"])));
      const file = program === "deno" || program === "bun" ? rest.find((a, k) => k > 0 || a !== "run") : rest[0];
      if (file !== undefined && file !== "-") return script(file, false);
      if (command.stdin !== undefined) return namesGitLab(command.stdin);
      return command.from !== undefined && files.has(basename(command.from)) ? script(command.from, false) : namesGitLab(whole);
    }
    if (program === "git") {
      const s = afterOptions(args, 0, GIT_OPTIONS_WITH_VALUE);
      // A `-c alias.<name>=!<command>` defines a shell alias the subcommand may run: its text decides.
      if (args.slice(0, s).some((a) => /^alias\.[^=]*=!/i.test(a))) return namesGitLab(whole);
      const sub = args[s], rest = args.slice(s + 1), first = rest[afterOptions(rest, 0, new Set())];
      if (sub !== undefined && REMOTE_GIT.has(sub)) return true;
      if (sub === "remote") return first === "update" || first === "show" || first === "prune" || first === "set-head";
      if (sub === "submodule" && first === "foreach") return reachesGitLab(rest.slice(rest.indexOf("foreach") + 1).filter((a) => !a.startsWith("--")).join(" "), files, depth + 1);
      if (sub === "submodule") return first === "update";
      return sub === "archive" && rest.some((a) => a.startsWith("--remote"));
    }
    if (NETWORK_CLIENTS.has(program) && args.some((a) => GITLAB_ADDRESS.test(a))) return true;
    if (RUNNERS.has(program)) return namesGitLab(args.join(" "));
    if (NETWORK_CLIENTS.has(program)) return false;
    if (program === "find") {
      const exec = args.findIndex((a) => /^-(?:exec|execdir|ok|okdir)$/.test(a));
      if (exec < 0) return false;
      const end = args.findIndex((a, k) => k > exec && (a === ";" || a === "+"));
      return commandReachesGitLab({ words: args.slice(exec + 1, end < 0 ? undefined : end) }, whole, files, depth + 1);
    }
    if (files.has(program)) return script(word, false);
    // A program that writes a file a later command may run: its content is kept by base name.
    const written = program === "cat" || program === "tee" ? command.stdin : program === "echo" || program === "printf" ? args.join(" ") : undefined;
    const targets = program === "tee" ? args.filter((a) => !a.startsWith("-")) : [command.to];
    if (written !== undefined) for (const t of targets) if (t !== undefined) files.set(basename(t), written);
    return false;
  }
  return false;
}

/**
 * Since GitLab #2726 a GitHub read counts the same: `gh` is read like `glab`, and `github.com` and `api.github.com`
 * are read like the GitLab host (the field and the score's "GitLab read" wording keep their names so stored scores
 * and --rescore still read).
 *
 * The GitLab reads the reviewer attempted, whether or not they succeeded, one entry per tool call: a Bash command that
 * starts a program reaching GitLab, and a WebFetch of the GitLab host. A run whose brief closes GitLab is scored with
 * this list, so a catch that came through a lookup is visible beside it (GitLab #2004). Each entry is the reviewer's
 * own text, which can carry a GitLab token it brought, and it is printed and written to the score files: it is
 * shape-redacted (redactSecrets) here, so --rescore gives what the run gave (review 276-S1-1).
 *
 * What a command runs decides, not the words in it (review 276-R2-1, 276-S2-1): `grep glab`, `git grep gitlab.com`,
 * `git diff -- src/glab.ts` and a quoted `'git fetch'` read only the checkout. shellCommands() splits the line, and
 * a command is a read when it redirects to or from Bash's `/dev/tcp/<GitLab host>/…`, or when its program, after
 * `NAME=value` words, keywords, a path prefix and wrappers (env, sudo, xargs, timeout, nice, exec, nohup, command,
 * time, stdbuf, npx, caffeinate, pnpm exec/dlx), is: `glab`; a network client (curl, wget, ssh, scp, sftp, rsync,
 * httpie, xh, nc, ncat, telnet, openssl) given the GitLab host as an address; git with a subcommand that contacts a
 * remote (fetch, pull, push, ls-remote, clone, fetch-pack, send-pack, request-pull, remote update/show/prune/set-head,
 * submodule update, archive --remote), after options whose values may be quoted and hold spaces; or one of those
 * started through `bash -c`, `sh -c`, `eval`, `env -S`, `watch`, `find -exec`, `git submodule foreach`, a heredoc or
 * here-string fed to a shell, or a script file this run wrote earlier (by a heredoc, echo or printf redirect, tee, or
 * the Write tool) and then runs. The checkout's `origin` is GitLab and git's credential helper answers there (see
 * replayEnv), so any remote git call counts.
 *
 * Listed on doubt, because a missed read is invisible in the score while a false one is printed beside it for a
 * person to judge: when the line's quoting or substitutions do not close, nesting passes four levels, the program is a
 * variable or a substitution, a `git -c alias.X=!…` alias is defined, an interpreter runs inline code (`node -e`,
 * `python -c`, `osascript -e` and the like) or a file this run wrote, a runner starts a command elsewhere (docker,
 * podman, ssh to another host, parallel, flock, script, sandbox-exec, arch, chroot, unshare, su, runuser, doas,
 * firejail), or a shell or interpreter reads its program from a pipe or from a
 * redirected file this run did not write, the text alone decides: glab, the host, or git beside a remote subcommand.
 * Not seen: a script file named on the command line that this run did not write in the transcript (one in the
 * checkout, or one changed by Edit), and a host given only as an IP address.
 */
export function gitlabReads(stream: string): string[] {
  const reads: string[] = [];
  const files = new Map<string, string>();
  for (const line of stream.split("\n")) {
    if (!line.startsWith("{")) continue;
    let event: { type?: unknown; message?: { content?: unknown } };
    try { event = JSON.parse(line) as typeof event; } catch { continue; }
    if (event.type !== "assistant" || !Array.isArray(event.message?.content)) continue;
    for (const part of event.message.content as { type?: unknown; name?: unknown; input?: { command?: unknown; url?: unknown; file_path?: unknown; content?: unknown } }[]) {
      if (part?.type !== "tool_use") continue;
      const { command, url, file_path: path, content } = part.input ?? {};
      if (part.name === "Write" && typeof path === "string" && typeof content === "string") files.set(basename(path), content);
      const read = part.name === "Bash" && typeof command === "string" && reachesGitLab(command, files) ? command : part.name === "WebFetch" && typeof url === "string" && GITLAB_ADDRESS.test(url) ? `WebFetch ${url}` : undefined;
      if (read !== undefined) reads.push(redactSecretsThen(read, [], (redacted) => redacted.slice(0, 200)));
    }
  }
  return reads;
}

const asArray = (v: unknown): Record<string, unknown>[] => (Array.isArray(v) ? (v as Record<string, unknown>[]) : []);
const mentions = (text: string, file: string): boolean => text.includes(file);

/** `raw` is the reviewer's final message, read only to say what an unparseable verdict mentioned; `cited` comes from citations(). */
export function scoreCase(c: ReplayCase, verdict: Record<string, unknown> | undefined, raw = "", cited: string[] = [], reads: string[] = []): CaseScore {
  const score: CaseScore = { id: c.id, reviewer: c.reviewer, kind: c.kind, outcome: "error", matched: [], knownOther: [], falseReports: [], cited, gitlabReads: reads };
  const shape = verdict ? verdictShapeError(c.reviewer, verdict) : (extractVerdict(raw, c.reviewer).error ?? "no parseable JSON verdict");
  if (!verdict || shape) {
    const named = c.expected.filter((e) => raw.includes(e.file)).map((e) => e.file);
    return { ...score, note: `${shape ?? "no verdict"}${named.length ? `; the unparsed text names ${named.join(", ")}` : ""}` };
  }
  const reports: Report[] = [];
  if (c.reviewer === "acceptance") {
    for (const issue of asArray(verdict.issues)) {
      for (const crit of asArray(issue.criteria)) {
        const v = String(crit.verdict);
        const label = `#${String(issue.number)}.${String(crit.index)} ${v}`;
        if (v !== "partial" && v !== "unmet") continue;
        const hit = c.expected.some((e) => e.issue === issue.number && e.criterion === crit.index);
        if (hit) score.matched.push(label);
        else reports.push({ text: `${label}: ${String(crit.evidence ?? "")}`, files: [], criterion: { issue: Number(issue.number), index: Number(crit.index) } });
      }
    }
    for (const concern of Array.isArray(verdict.blocking_concerns) ? verdict.blocking_concerns : []) reports.push({ text: `blocking concern: ${typeof concern === "string" ? concern : JSON.stringify(concern)}`, files: [], concern: true });
  } else {
    for (const f of asArray(verdict.findings)) {
      const instances = asArray(f.instances).map((i) => ({ file: String(i.file), line: Number(i.line) }));
      const label = `${String(f.id)} (${typeof f.severity === "string" ? f.severity : "no severity given"}): ${String(f.class ?? "").slice(0, 120)}`;
      const hit = instances.some((i) => c.expected.some((e) => e.lines && e.file === i.file && i.line >= windowOf(e)[0] && i.line <= windowOf(e)[1]));
      // Only an explicit pre-existing finding is non-blocking: MEASURED 2026-11-16, a reviewer that blocked on a finding left `severity` out of it.
      if (f.severity === "pre-existing") { if (hit) score.note = `matched ${String(f.id)} only as pre-existing, which does not block`; continue; }
      if (hit) score.matched.push(label);
      else reports.push({ text: label, files: instances.map((i) => i.file) });
    }
  }
  for (const r of reports) {
    // A criterion-level report is about one criterion: it matches only a known entry pinned to that criterion
    // (or an unpinned one whose file it names), and never the expected defect by naming its file: the
    // expected criterion already matched above, so another criterion naming that file is a different claim.
    // A blocking concern has no criterion and no file list, so naming an expected or known file is what
    // makes it a restatement.
    const knownMatch = (k: Known): boolean => {
      if (r.criterion && k.criterion !== undefined) return k.criterion === r.criterion.index && (k.issue === undefined || k.issue === r.criterion.issue);
      return r.files.includes(k.file) || mentions(r.text, k.file);
    };
    const known = c.known.find(knownMatch) ?? c.expected.find((e) => r.files.includes(e.file) || (r.concern === true && mentions(r.text, e.file)));
    if (known) score.knownOther.push(r.text);
    else score.falseReports.push(r.text);
  }
  // A reviewer that says it blocks but whose output holds nothing blocking contradicts itself: neither a clean result nor a miss.
  const blocking = score.matched.length + score.knownOther.length + score.falseReports.length;
  if (verdict.verdict === "block" && blocking === 0) return { ...score, outcome: "error", note: "inconsistent verdict: top-level verdict is block, but no blocking finding, criterion or concern was counted" };
  if (c.kind === "positive") score.outcome = score.matched.length > 0 ? "caught" : "missed";
  else score.outcome = score.falseReports.length > 0 ? "false-report" : "clean";
  return score;
}

/**
 * Traced escapes (bug issues with `Introduced-by: !N`, GitLab #1922) with no POSITIVE case and no recorded
 * exclusion. A negative's issue is the issue its clean change implemented, which can itself be an
 * escaped bug (review 247-R1-2: #1723 is bug-labelled and is neg-1723's issue), so negatives cover
 * nothing. A positive covers its escape only when its `mr` is the traced introducing MR, or when it
 * records why they differ (`tracedMrDiffers`).
 */
export function escapesWithoutCase<T extends { iid: number; mr: number | null }>(set: CaseSet, traced: readonly T[]): (T & { reason: string })[] {
  const excluded = new Set(set.escapeExclusions.map((x) => x.issue));
  return traced.flatMap((t) => {
    if (excluded.has(t.iid)) return [];
    const positives = set.cases.filter((c) => c.kind === "positive" && c.issue === t.iid);
    if (positives.length === 0) return [{ ...t, reason: "no positive case" }];
    // A trace that names a GitHub pull request has no merge request iid to compare (GitLab #2726): a positive case for the issue covers it.
    if (t.mr === null || positives.some((c) => c.mr === t.mr || c.tracedMrDiffers)) return [];
    return [{ ...t, reason: `positive case ${positives.map((c) => `${c.id} names !${c.mr ?? "none"}`).join(", ")}, the trace names !${t.mr}, and no tracedMrDiffers says why` }];
  });
}

interface RunCost { wallMs: number; costUsd: number | null; turns: number | null; inputTokens: number | null; outputTokens: number | null; cacheReadTokens: number | null; cacheWriteTokens: number | null }

/** Cost and size of one `claude -p --output-format json` run, as the CLI itself reports them. */
export function runCost(result: Record<string, unknown> | undefined, wallMs: number): RunCost {
  const usage = (result?.usage ?? {}) as Record<string, unknown>;
  const num = (v: unknown): number | null => (typeof v === "number" ? v : null);
  return { wallMs, costUsd: num(result?.total_cost_usd), turns: num(result?.num_turns), inputTokens: num(usage.input_tokens), outputTokens: num(usage.output_tokens), cacheReadTokens: num(usage.cache_read_input_tokens), cacheWriteTokens: num(usage.cache_creation_input_tokens) };
}

export function formatScores(rows: readonly { score: CaseScore; cost: RunCost | null }[]): string[] {
  const lines = rows.map(({ score: s, cost }) => {
    const money = cost ? ` [${(cost.wallMs / 60_000).toFixed(1)} min, ${cost.costUsd === null ? "cost not reported" : `$${cost.costUsd.toFixed(2)}`}, ${cost.turns ?? "?"} turns, ${cost.outputTokens ?? "?"} output tokens]` : "";
    const detail = [s.matched.length ? `matched ${s.matched.join("; ")}` : "", s.knownOther.length ? `known ${s.knownOther.length}` : "", s.falseReports.length ? `false reports ${s.falseReports.length}: ${s.falseReports.join(" | ")}` : "", s.cited.length ? `CITED BY PROFILE: ${s.cited.join(", ")}` : "", s.gitlabReads.length ? `GITLAB READS ${s.gitlabReads.length}: ${s.gitlabReads.join(" | ")}` : "", s.note ?? ""].filter(Boolean).join("; ");
    return `${s.id} ${s.reviewer} ${s.kind}: ${s.outcome.toUpperCase()}${detail ? ` (${detail})` : ""}${money}`;
  });
  for (const reviewer of Object.keys(REVIEWERS)) {
    const mine = rows.filter((r) => r.score.reviewer === reviewer).map((r) => r.score);
    if (mine.length === 0) continue;
    const pos = mine.filter((s) => s.kind === "positive"), neg = mine.filter((s) => s.kind === "negative");
    // A run that reached for GitLab may have read the answer (or, on a negative, that the change was clean), so it is held apart as a cited one is (review 276-R1-2).
    const uncited = pos.filter((s) => s.cited.length === 0), unread = (s: CaseScore): boolean => s.gitlabReads.length === 0;
    const caught = (of: CaseScore[]): string => `${of.filter((s) => s.outcome === "caught").length}/${of.length}`, clean = (of: CaseScore[]): string => `${of.filter((s) => s.outcome === "clean").length}/${of.length}`;
    lines.push(`SCORE ${reviewer}: caught ${caught(pos)} (not cited by a profile: ${caught(uncited)}; not cited and no GitLab read: ${caught(uncited.filter(unread))}), clean negatives ${clean(neg)} (no GitLab read: ${clean(neg.filter(unread))}), false reports ${mine.reduce((n, s) => n + s.falseReports.length, 0)}, errors ${mine.filter((s) => s.outcome === "error").length}`);
  }
  return lines;
}
