// GitLab#3094: what in a commit counts as AI attribution. The list is data, discovered from evidence rather than recalled:
// every row names where it was observed, and src/ai-authorship-patterns.test.ts holds a matching and a refused case for each
// row. A tool whose trailer format is documented but was not found in this repository's history or in the third-party
// corpus mirrors (aider, Gemini CLI, Devin, Windsurf, Amp, Codex cloud) is not listed: a pattern nothing observed is a
// guess, and a wrong guess reads a human as a machine.
//
// Precision comes before recall. An identity row needs the tool's own address or its bot name, never a name alone: a human
// called Claude, Cursor or Devin is not attributed. Automation that is not an AI coding tool (dependency, release, CI and
// translation bots) is classified apart and never counted.
//
// What a match means: the commit's own metadata (author, committer, a trailer or a footer) says an AI tool took part. Git
// does not authenticate those fields, so a match is a declaration, and a commit with none is not evidence the tool was unused.

export interface CommitIdentity {
  name: string;
  email: string;
}

type AttributionSource = "author" | "committer" | "co-author trailer" | "marker trailer" | "footer line";

interface IdentityPattern {
  id: string;
  tool: string;
  /** The whole display name. */
  name: RegExp;
  /** The part of the address after `@`, compared in lower case. */
  emailDomain?: string;
  /** The part before `@`. */
  emailLocal?: RegExp;
  /** Where it was seen; a row with no evidence does not belong here. */
  observed: readonly string[];
}

interface MarkerPattern {
  id: string;
  tool: string;
  /** A trailer key, compared in lower case. */
  trailer: string;
  value: RegExp;
  observed: readonly string[];
}

interface FooterPattern {
  id: string;
  tool: string;
  /** One line of the message body, whole. */
  line: RegExp;
  observed: readonly string[];
}

const THIS_HISTORY = "this repository's own history (committer, `Co-Authored-By` and `Claude-Session` lines of its commits)";
const MIRRORS = "the third-party corpus mirrors (full-history clones of public repositories)";

// Every row pins the tool's own address as observed (the exact local part, or the numeric id GitHub puts before a bot's login,
// at the vendor's or GitHub's own domain), never a display name alone and never a vendor domain with any local part: a person
// who is called Claude and writes from the vendor's company domain is a person.
const GITHUB_BOT_DOMAIN = "users.noreply.github.com";
const botLocal = (login: string): RegExp => new RegExp(`^\\d+\\+${login.replace(/[[\]]/g, "\\$&")}$`);

export const IDENTITY_PATTERNS: readonly IdentityPattern[] = [
  { id: "claude-identity", tool: "Claude", name: /^Claude(?: [^<>\n]{1,60})?$/, emailDomain: "anthropic.com", emailLocal: /^noreply$/, observed: [`${THIS_HISTORY}: \`Claude <model> <noreply@anthropic.com>\``, `${MIRRORS}: author, committer and co-author, in 11 of the 15 full-history mirrors`] },
  { id: "cursor-agent-identity", tool: "Cursor", name: /^Cursor(?: Agent)?$/i, emailDomain: "cursor.com", emailLocal: /^cursoragent$/, observed: [`${MIRRORS}: \`Cursor Agent <cursoragent@cursor.com>\` and \`Cursor <cursoragent@cursor.com>\` as author, committer and co-author`] },
  { id: "cursor-bot-identity", tool: "Cursor", name: /^cursor\[bot\]$/, emailDomain: GITHUB_BOT_DOMAIN, emailLocal: botLocal("cursor[bot]"), observed: [`${MIRRORS}: author and co-author`] },
  { id: "copilot-agent-identity", tool: "GitHub Copilot", name: /^copilot-swe-agent\[bot\]$/, emailDomain: GITHUB_BOT_DOMAIN, emailLocal: botLocal("Copilot"), observed: [`${MIRRORS}: \`copilot-swe-agent[bot] <NNN+Copilot@users.noreply.github.com>\` as author and committer`] },
  { id: "copilot-coauthor-identity", tool: "GitHub Copilot", name: /^Copilot(?: Autofix powered by AI)?$/, emailDomain: GITHUB_BOT_DOMAIN, emailLocal: botLocal("Copilot"), observed: [`${MIRRORS}: \`Copilot <NNN+Copilot@users.noreply.github.com>\` and \`Copilot Autofix powered by AI <NNN+Copilot@…>\` co-author`] },
  { id: "copilot-autofix-identity", tool: "GitHub Copilot", name: /^Copilot Autofix powered by AI$/, emailDomain: GITHUB_BOT_DOMAIN, emailLocal: botLocal("github-advanced-security[bot]"), observed: [`${MIRRORS}: \`Copilot Autofix powered by AI <NNN+github-advanced-security[bot]@users.noreply.github.com>\` co-author`] },
  { id: "copilot-address-identity", tool: "GitHub Copilot", name: /^(?:GitHub )?Copilot$/, emailDomain: "github.com", emailLocal: /^copilot$/, observed: [`${MIRRORS}: \`Copilot <copilot@github.com>\` and \`GitHub Copilot <copilot@github.com>\` co-author`] },
  { id: "jules-identity", tool: "Jules", name: /^google-labs-jules\[bot\]$/, emailDomain: GITHUB_BOT_DOMAIN, emailLocal: botLocal("google-labs-jules[bot]"), observed: [`${MIRRORS}: author and committer`] },
  { id: "coderabbit-identity", tool: "CodeRabbit", name: /^coderabbitai\[bot\]$/, emailDomain: GITHUB_BOT_DOMAIN, emailLocal: botLocal("coderabbitai[bot]"), observed: [`${MIRRORS}: co-author of commits that apply its suggestions`] },
  { id: "cubic-identity", tool: "cubic", name: /^cubic-dev-ai\[bot\]$/, emailDomain: GITHUB_BOT_DOMAIN, emailLocal: botLocal("cubic-dev-ai[bot]"), observed: [`${MIRRORS}: co-author of commits that apply its suggestions`] },
  { id: "sentry-seer-identity", tool: "Sentry Seer", name: /^seer-by-sentry\[bot\]$/, emailDomain: GITHUB_BOT_DOMAIN, emailLocal: botLocal("seer-by-sentry[bot]"), observed: [`${MIRRORS}: author`] },
];

export const MARKER_PATTERNS: readonly MarkerPattern[] = [
  { id: "claude-session-trailer", tool: "Claude", trailer: "claude-session", value: /^https:\/\/claude\.ai\/\S+$/, observed: [`${THIS_HISTORY}: \`Claude-Session: <session link>\``, `${MIRRORS}: same trailer`] },
  { id: "cursor-made-with-trailer", tool: "Cursor", trailer: "made-with", value: /^Cursor$/i, observed: [`${MIRRORS}: \`Made-with: Cursor\``] },
];

export const FOOTER_PATTERNS: readonly FooterPattern[] = [
  { id: "claude-code-footer", tool: "Claude", line: /^🤖 Generated with \[Claude Code\]\(https?:\/\/\S+\)$/, observed: [`${MIRRORS}: the generated-with line Claude Code appends to a commit message`] },
  { id: "cursor-assistance-footer", tool: "Cursor", line: /^AI assistance: Cursor Agent assisted with this change\.?$/, observed: [`${MIRRORS}: a one-line statement at the end of a message`] },
];

/**
 * Identities of automation that is not an AI coding tool. Classified apart so a dependency bump is never counted as AI
 * authorship and is never lost either: a name ending `[bot]` that no AI row matched, and the named bots that carry no suffix.
 * Observed in the same two sources (dependabot, github-actions, autofix-ci, sentry, snyk, Crowdin, GitBook).
 */
const AUTOMATION_NAME = /(?:\[bot\]|^snyk-bot|^Snyk bot|^Crowdin Bot|^gitbook-bot)$/i;

/** The rows an identity (an author, a committer or a co-author) matches. */
function identityRows(identity: CommitIdentity): IdentityPattern[] {
  const at = identity.email.lastIndexOf("@");
  const local = at < 0 ? "" : identity.email.slice(0, at);
  const domain = at < 0 ? "" : identity.email.slice(at + 1).toLowerCase();
  return IDENTITY_PATTERNS.filter((row) => row.name.test(identity.name) && (row.emailDomain === undefined || row.emailDomain === domain) && (row.emailLocal === undefined || row.emailLocal.test(local)));
}

/**
 * `Name <address>` as a trailer value carries it, or undefined for anything else. String operations only, no backtracking
 * expression: the address is cut at the LAST `<` and the name is trimmed after, so a name followed by a long run of
 * whitespace costs one pass over the value (GitLab#3094 round 1, 166-S1-1: a lazy name group and `\s*` over the same
 * whitespace cost about 200 steps per byte).
 */
function parseTrailerIdentity(value: string): CommitIdentity | undefined {
  const text = value.trim();
  if (!text.endsWith(">")) return undefined;
  const open = text.lastIndexOf("<");
  if (open <= 0) return undefined;
  const name = text.slice(0, open).trim();
  const email = text.slice(open + 1, -1);
  if (name.length === 0 || name.length > 200 || email.length === 0 || email.length > 200) return undefined;
  if (/[<>]/.test(name) || /[<>\s]/.test(email)) return undefined;
  return { name, email };
}

const TRAILER_LINE = /^([A-Za-z][A-Za-z0-9-]{0,63}):[ \t]*(\S.{0,2000})$/;
// A message line longer than this is not a trailer, a footer or a name: it is skipped, so one huge line costs one comparison.
const LINE_LIMIT = 4000;

interface AttributionMatch {
  pattern: string;
  tool: string;
  source: AttributionSource;
}

interface CommitAttribution {
  matches: AttributionMatch[];
  /** An automation identity (a bot that is no AI coding tool) was an author, committer or co-author. */
  automation: boolean;
}

/**
 * What one commit's own text says. `message` is the whole raw message and is read as data: split on newlines, each line
 * compared whole to a bounded pattern, nothing evaluated or interpolated. A trailer is a line that starts in column 0, in
 * any paragraph: a squash merge carries the trailers of each squashed commit in the middle of its message (MEASURED on a
 * corpus mirror: the last paragraph alone missed two such commits). An indented line is a quotation and is not read.
 */
export function attributeCommit(commit: { author: CommitIdentity; committer: CommitIdentity; message: string }): CommitAttribution {
  const matches: AttributionMatch[] = [];
  let automation = false;
  const identity = (who: CommitIdentity, source: AttributionSource): void => {
    const rows = identityRows(who);
    for (const row of rows) matches.push({ pattern: row.id, tool: row.tool, source });
    if (rows.length === 0 && AUTOMATION_NAME.test(who.name)) automation = true;
  };
  identity(commit.author, "author");
  identity(commit.committer, "committer");

  const lines = commit.message.split("\n").map((line) => (line.endsWith("\r") ? line.slice(0, -1) : line));
  for (const line of lines) {
    if (line.length > LINE_LIMIT) continue;
    for (const row of FOOTER_PATTERNS) if (row.line.test(line.trim())) matches.push({ pattern: row.id, tool: row.tool, source: "footer line" });
  }
  for (const line of lines) {
    if (line.length > LINE_LIMIT) continue;
    const trailer = TRAILER_LINE.exec(line);
    if (!trailer) continue;
    const key = trailer[1]!.toLowerCase();
    const value = trailer[2]!.trim();
    if (key === "co-authored-by") {
      const who = parseTrailerIdentity(value);
      if (who) identity(who, "co-author trailer");
      continue;
    }
    for (const row of MARKER_PATTERNS) if (row.trailer === key && row.value.test(value)) matches.push({ pattern: row.id, tool: row.tool, source: "marker trailer" });
  }
  return { matches, automation };
}
