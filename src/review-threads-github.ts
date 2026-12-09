// Reviewer findings as GitHub pull-request review threads (GitLab #2723), the GitHub backend of
// src/review-threads.ts: the same finding ids and hidden marker, the same `Resolution:` reply grammar
// and the same resolved-without-reason accounting, read through classifyThread and countAnswers.
//
// A thread is a pull-request REVIEW thread, the only conversation GitHub's "require conversation
// resolution" protection counts ("all conversations on code", REST `required_conversation_resolution`);
// an ordinary pull-request comment has no resolved state. Every thread is FILE-level
// (`subjectType: FILE`), so a finding with no diff line still gets one: it hangs on the first of the
// finding's own instance files that the pull request changes, else on the pull request's first changed
// file, and its body says which. A line-level thread would need the line to sit inside a diff hunk.
//
// Threads are added to one pending review that this run creates and then submits as COMMENT, because a
// thread added outside a review sits in the author's pending review, unseen by anyone else, until it is
// submitted (MEASURED on the scratch pull request john-harveyqa/Harvey#1, 2026-12-09). A pending review
// the operator already holds on the pull request is refused rather than published with ours, and a
// thread still in a pending review never counts as posted (519-R1-1).
//
// The repository is public (519-S1-1, 519-S2-1, 519-R2-1). Every body is checked before anything is
// sent: a home, scratch or temp path is replaced by a placeholder and counted, and a credential shape
// refuses the whole run, naming per finding the rule and the text around the match with the match
// hidden, so the verdict is fixed rather than published redacted. A security-pass finding is published
// as its id, severity and files only; its text stays with the supervisor.
//
// Anyone can comment on a public pull request (519-S1-2). A marker thread counts only when the caller
// wrote its first comment, and a Resolution reply only from the caller or an OWNER, MEMBER or
// COLLABORATOR; every other one is reported as foreign, never used.
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { classifyThread, findingIdOf, planPosts, threadBody, type Discussion, type Resolution, type ReviewFinding } from "./review-threads.js";
import { environmentCredentialValues, redactSecrets } from "./secret-redact.js";

interface GhRepo { owner: string; name: string }

// The allowlist: the only GraphQL documents this module sends. Every variable travels in the request
// body file, never in argv.
const DOCUMENTS = {
  threads: `query($owner:String!,$name:String!,$pr:Int!,$after:String){repository(owner:$owner,name:$name){pullRequest(number:$pr){reviewThreads(first:100,after:$after){pageInfo{hasNextPage endCursor} nodes{id isResolved comments(first:100){totalCount nodes{body createdAt viewerDidAuthor authorAssociation pullRequestReview{state}}}}}}}}`,
  files: `query($owner:String!,$name:String!,$pr:Int!,$after:String){repository(owner:$owner,name:$name){pullRequest(number:$pr){id reviews(states:PENDING,first:1){totalCount} files(first:100,after:$after){pageInfo{hasNextPage endCursor} nodes{path}}}}}`,
  pullRequests: `query($owner:String!,$name:String!,$after:String){repository(owner:$owner,name:$name){pullRequests(first:100,after:$after,orderBy:{field:UPDATED_AT,direction:DESC}){pageInfo{hasNextPage endCursor} nodes{number updatedAt}}}}`,
  openReview: `mutation($pr:ID!){addPullRequestReview(input:{pullRequestId:$pr}){pullRequestReview{id}}}`,
  addThread: `mutation($review:ID!,$path:String!,$body:String!){addPullRequestReviewThread(input:{pullRequestReviewId:$review,path:$path,body:$body,subjectType:FILE}){thread{id}}}`,
  submitReview: `mutation($review:ID!){submitPullRequestReview(input:{pullRequestReviewId:$review,event:COMMENT}){pullRequestReview{id state}}}`,
  discardReview: `mutation($review:ID!){deletePullRequestReview(input:{pullRequestReviewId:$review}){pullRequestReview{id}}}`,
  reply: `mutation($thread:ID!,$body:String!){addPullRequestReviewThreadReply(input:{pullRequestReviewThreadId:$thread,body:$body}){comment{id}}}`,
  resolve: `mutation($thread:ID!){resolveReviewThread(input:{threadId:$thread}){thread{id isResolved}}}`,
} as const;
type DocumentName = keyof typeof DOCUMENTS;

export interface GhApi { graphql(document: DocumentName, variables: Record<string, unknown>): unknown }

const REPO_RE = /^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/;

export function parseRepo(text: string): GhRepo {
  if (!REPO_RE.test(text)) throw new Error(`--repo must be owner/name, got ${JSON.stringify(text)}`);
  const [owner, name] = text.split("/") as [string, string];
  return { owner, name };
}

// `--hostname github.com` is fixed so a GH_HOST in the environment does not send the call elsewhere. The
// body is a JSON file given to `--input`, so no finding text reaches argv and gh's `{owner}` style
// field placeholders never apply to it.
export function createGhApi(bin = "gh"): GhApi {
  return {
    graphql(document, variables) {
      if (!Object.hasOwn(DOCUMENTS, document)) throw new Error(`refusing unexpected GraphQL document ${String(document)}`);
      const dir = mkdtempSync(join(tmpdir(), "review-threads-gh-"));
      try {
        const file = join(dir, "body.json");
        writeFileSync(file, JSON.stringify({ query: DOCUMENTS[document], variables }));
        const out = execFileSync(bin, ["api", "--hostname", "github.com", "--method", "POST", "graphql", "--input", file], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
        const parsed = JSON.parse(out) as { data?: unknown; errors?: { message?: string }[] };
        if (parsed.errors?.length) throw new Error(`GitHub GraphQL ${document}: ${parsed.errors.map((e) => e.message).join("; ")}`);
        return parsed.data;
      } finally { rmSync(dir, { recursive: true, force: true }); }
    },
  };
}

interface Page<T> { pageInfo: { hasNextPage: boolean; endCursor: string | null }; nodes: T[] }

function pages<T>(readPage: (after: string | null) => Page<T>): T[] {
  const out: T[] = [];
  for (let after: string | null = null; ;) {
    const page = readPage(after);
    out.push(...page.nodes);
    if (!page.pageInfo.hasNextPage) return out;
    after = page.pageInfo.endCursor;
  }
}

interface PullRequestShape<K extends string, T> { repository: { pullRequest: Record<K, T> | null } | null }

function pullRequestOf<K extends string, T>(data: unknown, pr: number): Record<K, T> {
  const node = (data as PullRequestShape<K, T>).repository?.pullRequest;
  if (!node) throw new Error(`no pull request #${pr} in the repository`);
  return node;
}

// The public-egress check (519-S1-1, 519-S2-1, 519-R2-1), run on every body as it would be sent.
//
// A local path is not a credential, but it names this machine's accounts and scratch folders, so each
// home, scratch or temp path is replaced whole by LOCAL_PATH and the run prints how many it replaced.
//
// A credential shape refuses the whole run, and for each refused finding the error names the rule and
// shows the text around the match with every match hidden. The rules sit on top of redactSecrets, whose
// recall covers only the shapes it knows and this environment's own values (519-S2-1). A value next to a
// credential name, or one redactSecrets hides, is refused unless it is one of a few exempt forms and the
// rest of its line is plain prose (exemptValue, 519-S3-1, 519-S4-1), so "an Authorization: Bearer header
// reaches" and "api_key = process.env.KEY" are sent, and a weak password, a constant, a dotted name or an
// exempt read with a fallback after it is not.
const LOCAL_PATH = "[local path]";
// Characters that end a path (a character class body). Whitespace goes last: the spawn guard reads a
// string that opens with an escape and a quote as a piece of a child_process loader.
const PATH_STOP = "<>()\\[\\]{},;|`'\"\\s";
const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

function localPathRe(): RegExp {
  const own = [homedir(), tmpdir()].filter((root) => root.length > 1).map(escapeRe);
  const roots = [...own, `/(?:Users|home|Volumes)/[^/${PATH_STOP}]+`, "/root", "/private/(?:tmp|var)", "/tmp", "/var/(?:folders|tmp)", "~(?=/)"];
  return new RegExp(`(?<![\\w.~-])(?:${roots.join("|")})(?=[/${PATH_STOP}]|$)[^${PATH_STOP}]*`, "g");
}

function replaceLocalPaths(text: string): { text: string; count: number } {
  let count = 0;
  const out = text.replace(localPathRe(), (path) => {
    count++;
    return LOCAL_PATH + (/[.,:;!?]+$/.exec(path)?.[0] ?? "");
  });
  return { text: out, count };
}

interface Hit { from: number; to: number; rule: string }

// The nouns that sit next to a credential name in a reviewer's prose. A word not on this list is
// refused: weak passwords are ordinary words (519-S3-1). Add a word only with the measured sentence
// that needs it.
const PROSE_WORDS = new Set([
  "header", // measured: "an Authorization: Bearer header reaches the log" (519-R2-1)
  "value", // measured: "set token: value in the header" (519-R2-1)
  // The round-3 list for a state or kind named after a credential: "token: undefined", "secret: [REDACTED]".
  "field", "variable", "string", "missing", "required", "undefined", "null", "none", "unset", "empty", "redacted", "placeholder", "hidden",
  // Measured in the !518-!521 reviewer verdicts (519-S3-1 corpus run):
  "assignment", // "an api_key assignment to process.env"
  "assignments", // "SUPABASE_SERVICE_ROLE_KEY= and SERVICE_ROLE_KEY= assignments"
  "redaction", // "with no secret redaction and no scrubbing of local paths"
  "reviewer", // "rejects ordinary, non-secret reviewer evidence"
  "any", // "on top of redactSecrets: any NAME=value or NAME: value"
  "an", // "forms that are never a credential: an identifier path"
  "six", // "with no environment secrets: six weak-password, constant-name and dotted-name assignments"
]);

// An environment read of one upper-snake name: `process.env.KEY`, `import.meta.env.VITE_KEY`,
// `os.environ["KEY"]`, `Deno.env.get("KEY")`, or the bare root.
const ENV_READ = /(?:process\.env|import\.meta\.env|os\.environ|Deno\.env)(?:\.[A-Z_][A-Z0-9_]*(?![\w$])|\.get(?:\(\s*["'][A-Z_][A-Z0-9_]*["']\s*\))?(?![\w$])|\[\s*["'][A-Z_][A-Z0-9_]*["']\s*\])?/y;

// Where an exempt value ends in `text`, or undefined when the value at from..to is not exempt (519-S3-1,
// 519-S4-1): an environment read (ENV_READ), an upper-snake shell variable (`$VAR`, `${VAR}`), an
// angle-bracket placeholder of letters, spaces and hyphens, asterisks or an ellipsis, or a PROSE_WORDS noun.
function exemptEnd(text: string, from: number, to: number): number | undefined {
  const start = from + /^[`'"([{]*/.exec(text.slice(from, to))![0].length;
  ENV_READ.lastIndex = start;
  if (ENV_READ.exec(text)) return ENV_READ.lastIndex;
  const v = text.slice(start, to).replace(/[`'".,:;([)\]}]+$/, "");
  const exempt = v === ""
    || /^(?:\$\{[A-Z_][A-Z0-9_]*\}?|\$[A-Z_][A-Z0-9_]*)$/.test(v) // the closing brace is trimmed with the punctuation above
    || /^<[A-Za-z][A-Za-z -]*>$/.test(v)
    || /^(?:\*+|\.{3}|…)$/.test(v)
    || PROSE_WORDS.has(v.toLowerCase());
  return exempt ? to : undefined;
}

// A bare environment root names where a value is read, never the value ("an api_key assignment to process.env").
const ENV_ROOT = /^(?:process\.env|import\.meta\.env|os\.environ|Deno\.env)$/;

// Words that join a fallback to an exempt value in code (`x or "pw"`, `a if c else pw`).
const FALLBACK_WORDS = new Set(["or", "else", "otherwise", "fallback", "default"]);

// An exemption holds only when the rest of the line after the exempt value is provably harmless
// (519-S4-1): closing punctuation (not `?`, the ternary), lower-case words and bare environment roots,
// nothing else. A fallback literal, an operator, a quote, a digit, a capital or anything not foreseen
// refuses. Inside an inline code span the rest ends at the span's closing backtick; outside one a
// backtick is not a word and refuses. Code continues across lines, so the next non-blank line must open
// as prose does (a letter, a digit, `#`, or a list or quote marker and a space) and not with a fallback
// word; otherwise it is part of the rest and refuses.
const SAFE_LINE_START = /^(?:[A-Za-z0-9#]|[-*>] )/;

function rest(text: string, at: number): { end: number; continued: boolean } {
  const lineStart = text.lastIndexOf("\n", at - 1) + 1;
  const lineEnd = text.indexOf("\n", at) < 0 ? text.length : text.indexOf("\n", at);
  if ((text.slice(lineStart, at).split("`").length - 1) % 2 === 1) {
    const close = text.indexOf("`", at);
    if (close >= 0 && close < lineEnd) return { end: close, continued: false };
  }
  const next = /^(?:[ \t]*\n)+[ \t]*([^\n]*)/.exec(text.slice(lineEnd));
  const line = next?.[1] ?? "";
  const first = /^[A-Za-z]+/.exec(line)?.[0].toLowerCase();
  if (line === "" || (SAFE_LINE_START.test(line) && !(first && FALLBACK_WORDS.has(first)))) return { end: lineEnd, continued: false };
  return { end: lineEnd + next![0].length, continued: true };
}
const restEnd = (text: string, at: number): number => rest(text, at).end;

function plainRest(text: string, at: number): boolean {
  const { end, continued } = rest(text, at);
  return !continued && text.slice(at, end).split(/\s+/).every((token) => {
    const w = token.replace(/[.,;!)\]}]+$/, "");
    return w === "" || ENV_ROOT.test(w) || (/^[a-z]+(?:-[a-z]+)*$/.test(w) && !FALLBACK_WORDS.has(w));
  });
}

// The span to hide when the value at from..to is not exempt, or undefined when it is. A value that is
// exempt in itself but followed by more than plain prose hides the rest of the line too, where the
// fallback literal sits.
function unexempted(text: string, from: number, to: number): { from: number; to: number } | undefined {
  const end = exemptEnd(text, from, to);
  if (end === undefined) return { from, to };
  return plainRest(text, end) ? undefined : { from, to: Math.max(to, restEnd(text, end)) };
}

// An environment read whose own name is a credential name (`process.env.API_KEY`), in any case. The match
// ends at the name, so a default argument (`os.environ.get("API_KEY", "...")`) is in the rest.
const ENV_NAMED = /(?:process\.env|import\.meta\.env|os\.environ|Deno\.env)(?:\.get\(\s*["']([A-Za-z_]\w*)["']|\.([A-Za-z_]\w*)|\[\s*["']([A-Za-z_]\w*)["'])/g;

// The name test is redact-secrets' own (environmentCredentialValues holds a value only under a credential
// name), so the two never disagree; a name ending in _KEY, _SECRET or _TOKEN counts as well.
const credentialName = (name: string): boolean => {
  const n = name.replaceAll("-", "_");
  return /_(?:KEY|SECRET|TOKEN)$/i.test(n) || environmentCredentialValues({ [n]: "xxxxxxxx" }).length > 0;
};

const ASSIGNMENT = /(?<![A-Za-z0-9_])(["']?)([A-Za-z_][\w.-]*)\1\s*(?::|=(?![=>]))\s*["'`]?(?:(?:Bearer|Basic|Token|Digest)\s+)?(<[^<>\n]{1,40}>|[^\s"'`,;]+)/dgi;

const VENDOR_PREFIX = /(?<![A-Za-z0-9_-])(?:sk-ant-|sk-proj-|sk-|npm_|sb_secret_|AGE-SECRET-KEY-|gh[opsu]_|github_pat_|glpat-|xox[abp]-)[A-Za-z0-9_-]{8,}/g;

// A run of the base64 or base64url alphabet. Its separators also join path segments and identifier words,
// so each segment is judged alone and so is every stretch of segments that are not lowercase-and-digits
// (a random token's pieces, almost never lowercase alone): `actions/runs/48263882915`, a branch name or a
// camelCase function name is not a key, and `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` is.
const BASE64_RUNS: [RegExp, RegExp][] = [[/[A-Za-z0-9+/]{32,}={0,2}/g, /\//], [/[A-Za-z0-9_-]{32,}/g, /[_-]/]];
const WORD = /^(?:[a-z]{2,}|[A-Z][a-z]{2,}|[A-Z]{2,}(?![a-z]))(?:[A-Z][a-z]{2,}|[A-Z]{2,}(?![a-z]))*$/;
const wordy = (s: string): boolean => s.split(/[+/=_-]+/).filter(Boolean).every((p) => WORD.test(p));
const keyLike = (s: string): boolean => s.length >= 32 && !/^[0-9a-fA-F]+$/.test(s) && (/\d/.test(s) || !wordy(s));

function base64RunCounts(run: string, sep: RegExp): boolean {
  const parts = run.split(new RegExp(`(${sep.source})`));
  const stretches: string[] = [];
  let open = "";
  for (let i = 0; i < parts.length; i += 2) {
    const seg = parts[i]!;
    if (/^[a-z0-9]*$/.test(seg)) { if (open) stretches.push(open); open = ""; } else open = open ? `${open}${parts[i - 1]}${seg}` : seg;
  }
  if (open) stretches.push(open);
  return [...parts.filter((_, i) => i % 2 === 0), ...stretches].some(keyLike);
}

// A pure-hex run is sent at 7 to 31 characters (short shas, fingerprints, callKey hashes) or as exactly 40
// lower-case characters (a git sha): that is the evidence reviews cite. 32 to 39, 41 and more, and an
// upper-case run of 32 or more are key lengths (a 32-hex auth token, a 64-hex key) and are refused.
const HEX_RUN = /(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,}(?![0-9A-Fa-f])/g;
const GIT_SHA = /^[0-9a-f]{40}$/;
// A vendor hit covers the whole token it sits in, so an excerpt never shows the token's other pieces.
const TOKEN_CHAR = /[A-Za-z0-9._~+/=-]/;

// Where each run redactSecrets replaced lies in `text`. The leftmost and rightmost readings must agree;
// otherwise the replaced text is not known and the caller refuses.
function replacedSpans(text: string, redacted: string): { from: number; to: number }[] | undefined {
  if (redacted === text) return [];
  const pieces = redacted.split("[REDACTED]");
  const first = pieces[0]!;
  const last = pieces.at(-1)!;
  if (!text.startsWith(first) || !text.endsWith(last) || text.length - last.length <= first.length) return undefined;
  const left: { from: number; to: number }[] = [];
  let pos = first.length;
  for (let i = 1; i < pieces.length; i++) {
    const at = i === pieces.length - 1 ? text.length - last.length : text.indexOf(pieces[i]!, pos + 1);
    if (at <= pos) return undefined;
    left.push({ from: pos, to: at });
    pos = at + pieces[i]!.length;
  }
  const right: { from: number; to: number }[] = [];
  pos = text.length - last.length;
  for (let i = pieces.length - 2; i >= 1; i--) {
    const at = text.lastIndexOf(pieces[i]!, pos - 1 - pieces[i]!.length);
    if (at < first.length + 1 || at + pieces[i]!.length >= pos) return undefined;
    right.unshift({ from: at + pieces[i]!.length, to: pos });
    pos = at;
  }
  right.unshift({ from: first.length, to: pos });
  return JSON.stringify(left) === JSON.stringify(right) ? left : undefined;
}

function credentialHits(text: string, secrets: readonly string[]): { hits: Hit[]; shown: { from: number; to: number }[] | undefined } {
  const hits: Hit[] = [];
  for (const m of text.matchAll(ASSIGNMENT)) {
    const [from, to] = m.indices![3]!;
    const hide = credentialName(m[2]!) ? unexempted(text, from, to) : undefined;
    if (hide) hits.push({ ...hide, rule: "credential-named value" });
  }
  // A credential-named environment read is a credential name too: whatever follows it on its line must be
  // plain prose, so a fallback literal (`process.env.API_KEY ?? "..."`) refuses under any variable name.
  for (const m of text.matchAll(ENV_NAMED)) {
    const end = m.index + m[0].length;
    if (credentialName(m[1] ?? m[2] ?? m[3]!) && !plainRest(text, end)) hits.push({ from: end, to: restEnd(text, end), rule: "code after a credential-named environment read" });
  }
  for (const m of text.matchAll(VENDOR_PREFIX)) {
    if (/^npm_[a-z_]+$/.test(m[0])) continue;
    let from = m.index;
    let to = m.index + m[0].length;
    while (from > 0 && TOKEN_CHAR.test(text[from - 1]!)) from--;
    while (to < text.length && TOKEN_CHAR.test(text[to]!)) to++;
    hits.push({ from, to, rule: "vendor key prefix" });
  }
  for (const [re, sep] of BASE64_RUNS) for (const m of text.matchAll(re)) if (base64RunCounts(m[0], sep)) hits.push({ from: m.index, to: m.index + m[0].length, rule: "base64 run of 32+" });
  for (const m of text.matchAll(HEX_RUN)) if (!GIT_SHA.test(m[0])) hits.push({ from: m.index, to: m.index + m[0].length, rule: "hex run of key length" });
  const withHeld = replacedSpans(text, redactSecrets(text, secrets));
  const patterns = replacedSpans(text, redactSecrets(text, []));
  if (!withHeld || !patterns) return { hits: [...hits, { from: 0, to: text.length, rule: "redaction that could not be located" }], shown: undefined };
  for (const s of withHeld) {
    if (!patterns.some((p) => p.from === s.from && p.to === s.to)) hits.push({ ...s, rule: "this environment's credential value" });
    else {
      const hide = unexempted(text, s.from, s.to);
      if (hide) hits.push({ ...hide, rule: "credential pattern" });
    }
  }
  return { hits, shown: withHeld };
}

// The refused body with every hit and every run redactSecrets replaces hidden, cut around each hit.
function excerpts(text: string, hits: Hit[], shown: { from: number; to: number }[] | undefined): string[] {
  if (!shown) return ["excerpt withheld: the redacted text could not be lined up with the original"];
  const spans = [...hits.map((h) => ({ ...h, hit: true })), ...shown.map((s) => ({ ...s, rule: "", hit: false }))].sort((a, b) => a.from - b.from);
  const merged: { from: number; to: number; rules: Set<string>; hit: boolean }[] = [];
  for (const s of spans) {
    const top = merged.at(-1);
    if (top && s.from < top.to) { top.to = Math.max(top.to, s.to); if (s.hit) { top.rules.add(s.rule); top.hit = true; } } else merged.push({ from: s.from, to: s.to, rules: new Set(s.hit ? [s.rule] : []), hit: s.hit });
  }
  let masked = "";
  let at = 0;
  const marks: { from: number; to: number; rules: string }[] = [];
  for (const m of merged) {
    masked += text.slice(at, m.from);
    const label = m.hit ? `[hidden: ${[...m.rules].join(", ")}]` : "[REDACTED]";
    if (m.hit) marks.push({ from: masked.length, to: masked.length + label.length, rules: [...m.rules].join(", ") });
    masked += label;
    at = m.to;
  }
  masked += text.slice(at);
  return marks.map((m) => `${m.rules}: "${masked.slice(Math.max(0, m.from - 40), m.to + 40).replace(/\s*\n\s*/g, " ⏎ ")}"`);
}

// Every body made publishable or the whole run refused: paths replaced, credential shapes refused.
function publishable(bodies: { id: string; body: string }[], secrets: readonly string[]): { sent: string[]; rewritten: string[] } {
  const refused: string[] = [];
  const rewritten: string[] = [];
  const sent = bodies.map(({ id, body }) => {
    const { text, count } = replaceLocalPaths(body);
    if (count) rewritten.push(`${id}: ${count} local path${count === 1 ? "" : "s"} replaced with ${LOCAL_PATH}`);
    const { hits, shown } = credentialHits(text, secrets);
    if (hits.length) refused.push(...excerpts(text, hits, shown).map((line) => `  ${id}: ${line}`));
    return text;
  });
  if (refused.length) throw new Error(`refusing to publish to GitHub; nothing was sent. Each line names a finding, the rule that fired and the text around the match with the match hidden; reword those findings and run again:\n${refused.join("\n")}`);
  return { sent, rewritten };
}

const SECURITY_HELD = "The full text of this security finding is held privately by the supervisor and is not published on this public repository.";

// A security-pass finding is known by its source or by its `-S` id, so a verdict that drops `pass` still
// keeps its text off the public thread.
function publicFinding(f: ReviewFinding): ReviewFinding {
  if (f.source !== "security-reviewer" && !/-S\d+-\d+$/.test(f.id)) return f;
  return { ...f, body: `Severity: ${f.severity ?? "unstated"}\nFiles: ${(f.files ?? []).join(", ") || "none named"}\n\n${SECURITY_HELD}` };
}

interface CommentNode { body: string; createdAt: string; viewerDidAuthor: boolean; authorAssociation: string; pullRequestReview: { state: string } | null }
interface ThreadNode { id: string; isResolved: boolean; comments: { totalCount: number; nodes: CommentNode[] } }
interface Thread { d: Discussion; resolved: boolean; pending: boolean; ours: boolean; foreignAnswers: string[] }

const TRUSTED_ASSOCIATIONS = new Set(["OWNER", "MEMBER", "COLLABORATOR"]);
const RESOLUTION_LINE = /^\s*Resolution:/im;
const trusted = (c: CommentNode): boolean => c.viewerDidAuthor === true || TRUSTED_ASSOCIATIONS.has(c.authorAssociation);

function listThreads(api: GhApi, repo: GhRepo, pr: number): Thread[] {
  const nodes = pages((after) => pullRequestOf<"reviewThreads", Page<ThreadNode>>(api.graphql("threads", { ...repo, pr, after }), pr).reviewThreads);
  return nodes.map((t) => {
    // classifyThread reads the LAST Resolution reply, so a thread whose tail is not read would be
    // misclassified; fail rather than count it.
    if (t.comments.totalCount > t.comments.nodes.length) throw new Error(`review thread ${t.id} on #${pr} has ${t.comments.totalCount} comments; only ${t.comments.nodes.length} are read`);
    const [head, ...replies] = t.comments.nodes;
    return {
      d: { id: t.id, notes: [head, ...replies.filter(trusted)].filter((c): c is CommentNode => c !== undefined).map((c) => ({ body: c.body, created_at: c.createdAt })) },
      resolved: t.isResolved,
      pending: head?.pullRequestReview?.state === "PENDING",
      ours: head?.viewerDidAuthor === true,
      foreignAnswers: replies.filter((c) => !trusted(c) && RESOLUTION_LINE.test(c.body)).map((c) => c.authorAssociation),
    };
  });
}

// Every marker thread or Resolution reply not used, said once per pull request so none is skipped silently.
function foreignOf(threads: Thread[], pr: number): string[] {
  return threads.flatMap((t) => {
    const id = findingIdOf(t.d);
    if (id === undefined) return [];
    if (!t.ours) return [`#${pr} ${id}: marker thread ${t.d.id} not written by you, not used`];
    return t.foreignAnswers.length ? [`#${pr} ${id}: ${t.foreignAnswers.length} Resolution repl${t.foreignAnswers.length === 1 ? "y" : "ies"} from ${t.foreignAnswers.join(", ")}, not counted`] : [];
  });
}

function anchorPath(f: ReviewFinding, changed: string[]): string {
  const own = (f.files ?? []).find((file) => changed.includes(file));
  const path = own ?? changed[0];
  if (path === undefined) throw new Error(`the pull request changes no file, so finding ${f.id} has nothing to hang a review thread on`);
  return path;
}

const why = (x: unknown): string => (x instanceof Error ? x.message : String(x));

export function postFindingsGithub(api: GhApi, repo: GhRepo, pr: number, findings: ReviewFinding[], dryRun: boolean, secrets: readonly string[] = environmentCredentialValues(process.env)): { posted: string[]; skipped: string[]; foreign: string[]; rewritten: string[] } {
  const threads = listThreads(api, repo, pr);
  const foreign = foreignOf(threads, pr);
  const { post, skipped } = planPosts(findings, threads.filter((t) => t.ours && !t.pending).map((t) => t.d));
  const { sent, rewritten } = publishable(post.map((f) => ({ id: f.id, body: threadBody(publicFinding(f)) })), secrets);
  const bodies = post.map((f, i) => ({ f, body: sent[i]! }));
  if (dryRun || post.length === 0) return { posted: post.map((f) => f.id), skipped, foreign, rewritten };
  let id = "";
  let pendingReviews = 0;
  const changed = pages((after) => {
    const node = pullRequestOf<"id" | "reviews" | "files", unknown>(api.graphql("files", { ...repo, pr, after }), pr);
    id = node.id as string;
    pendingReviews = (node.reviews as { totalCount: number }).totalCount;
    return node.files as Page<{ path: string }>;
  }).map((n) => n.path);
  if (pendingReviews > 0) throw new Error(`#${pr} already has a pending review of yours; submit or discard it first, so its drafts are not published with these findings`);
  const review = (api.graphql("openReview", { pr: id }) as { addPullRequestReview: { pullRequestReview: { id: string } } }).addPullRequestReview.pullRequestReview.id;
  try {
    for (const { f, body } of bodies) {
      const path = anchorPath(f, changed);
      const where = (f.files ?? []).includes(path) ? `Anchored on \`${path}\`, a file this finding names.` : `Anchored on \`${path}\`, the pull request's first changed file: this finding names no file the pull request changes.`;
      api.graphql("addThread", { review, path, body: `${body}\n\n${where}` });
    }
    api.graphql("submitReview", { review });
  } catch (e) {
    try { api.graphql("discardReview", { review }); } catch (d) { throw new Error(`${why(e)}; the pending review ${review} holding this run's threads was not discarded either, so a later post refuses until it is submitted or discarded: ${why(d)}`); }
    throw e;
  }
  return { posted: post.map((f) => f.id), skipped, foreign, rewritten };
}

export function resolveFindingGithub(api: GhApi, repo: GhRepo, pr: number, id: string, reason: Resolution, text: string, secrets: readonly string[] = environmentCredentialValues(process.env)): { rewritten: string[] } {
  const { sent: [body], rewritten } = publishable([{ id, body: `Resolution: ${reason} ${text}`.trim() }], secrets);
  const hit = listThreads(api, repo, pr).find((t) => t.ours && !t.pending && findingIdOf(t.d) === id);
  if (!hit) throw new Error(`no thread of yours for finding ${id} on pull request #${pr}`);
  api.graphql("reply", { thread: hit.d.id, body });
  api.graphql("resolve", { thread: hit.d.id });
  return { rewritten };
}

export function prsUpdatedSince(api: GhApi, repo: GhRepo, since: Date): number[] {
  const out: number[] = [];
  for (let after: string | null = null; ;) {
    const page: Page<{ number: number; updatedAt: string }> = (api.graphql("pullRequests", { ...repo, after }) as { repository: { pullRequests: Page<{ number: number; updatedAt: string }> } }).repository.pullRequests;
    for (const n of page.nodes) {
      if (Date.parse(n.updatedAt) < since.getTime()) return out;
      out.push(n.number);
    }
    if (!page.pageInfo.hasNextPage) return out;
    after = page.pageInfo.endCursor;
  }
}

// A thread still in a pending review is the author's unpublished draft, so it is not counted.
export function collectRowsGithub(api: GhApi, repo: GhRepo, prs: number[]): { rows: { mrIid: number; id: string; createdAt: string; answer: ReturnType<typeof classifyThread> }[]; foreign: string[] } {
  const foreign: string[] = [];
  const rows = prs.flatMap((pr) => {
    const threads = listThreads(api, repo, pr);
    foreign.push(...foreignOf(threads, pr));
    return threads.flatMap(({ d, resolved, pending, ours }) => {
      const id = findingIdOf(d);
      return id && ours && !pending ? [{ mrIid: pr, id, createdAt: d.notes[0]?.created_at ?? "", answer: classifyThread(d, resolved) }] : [];
    });
  });
  return { rows, foreign };
}
