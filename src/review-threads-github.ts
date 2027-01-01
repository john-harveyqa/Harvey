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
// hidden, so the verdict is fixed rather than published redacted. A security-pass finding goes through the
// same check and is published in full; one the check refuses fails the run before any write.
//
// Anyone can comment on a public pull request (519-S1-2). A marker thread counts only when the caller
// wrote its first comment, and a Resolution reply only from the caller or an OWNER, MEMBER or
// COLLABORATOR; every other one is reported as foreign, never used.
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { HOST_ANSWER_TIMEOUT_SECONDS, killedRead } from "./rate-limit-retry.js";
import { deadlineOptions, killedWrite } from "./host-deadline.js";
import { blankProse, dotenvValues, holdsKnownCredential, isCapitalIdentifier, readsAsProse, type EgressOverride, overrideRecord, sectionLinksAsWords } from "./review-egress-prose.js";
import { classifyThread, findingIdOf, planPosts, threadBody, type Discussion, type Resolution, type ReviewFinding } from "./review-threads.js";
import { environmentCredentialValues, redactSecrets, replacedSpans, withStrippedHeld, withoutInvisible } from "./secret-redact.js";

export interface GhRepo { owner: string; name: string }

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
export function createGhApi(bin = "gh", timeoutSeconds = HOST_ANSWER_TIMEOUT_SECONDS): GhApi {
  return {
    graphql(document, variables) {
      if (!Object.hasOwn(DOCUMENTS, document)) throw new Error(`refusing unexpected GraphQL document ${String(document)}`);
      const dir = mkdtempSync(join(tmpdir(), "review-threads-gh-"));
      try {
        const file = join(dir, "body.json");
        writeFileSync(file, JSON.stringify({ query: DOCUMENTS[document], variables }));
        // A mutation killed at the deadline may have landed, so it is reported as unknown and not as a failed read.
        const query = DOCUMENTS[document].startsWith("query");
        let out: string;
        try {
          out = execFileSync(bin, ["api", "--hostname", "github.com", "--method", "POST", "graphql", "--input", file], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, ...deadlineOptions(timeoutSeconds) });
        } catch (e) {
          const request = `gh api graphql (${document})`;
          throw query ? killedRead(e, request, timeoutSeconds) : killedWrite(e, request, timeoutSeconds, "Run the same command again: it reads the pull request's threads first, does not send a thread or reply that is already there, and post refuses while a pending review of yours is open.");
        }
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
// recall covers only the shapes it knows and this environment's own values (519-S2-1). A credential name
// followed by `=` or `:` and a value, a credential-named environment read, and a run redactSecrets hides
// are refused whatever the value, with the rest of the line hidden. So is a value after a dotenv file name
// and a colon (GitLab #3414, dotenvValues). Four fix rounds each found a value
// the next exemption let through (519-S3-1 to 519-S5-1), so the one exemption is a file named with its line
// (isFileLineReference), and the constructs src/review-egress-prose.ts blanks because they leave no
// room for a value (GitLab #3355); any other refused finding is reworded to name the identifier in
// prose, not in `name = value` form, or a person lifts a context rule for one named phrase.
const LOCAL_PATH = "[local path]";
// Characters that end a path (a character class body). Whitespace goes last: the spawn guard reads a
// string that opens with an escape and a quote as a piece of a child_process loader.
const PATH_STOP = "<>()\\[\\]{},;|`'\"\\s";
const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const rootsWith = (sep: string, name: string): string[] => [
  ...[homedir(), tmpdir()].filter((root) => root.length > 1).map((root) => escapeRe(root).replaceAll("/", sep)),
  `${sep}(?:Users|home|Volumes)${sep}${name}`, `${sep}root`, `${sep}private${sep}(?:tmp|var)`, `${sep}tmp`, `${sep}var${sep}(?:folders|tmp)`, `~(?=${sep})`,
];

// This machine's own home and temp roots that hold a stop character, and the same with any backslashed slash spelling.
const ownStopRoots = (): string[] => [homedir(), tmpdir()].filter((root) => root.length > 1 && new RegExp(`[${PATH_STOP}]`).test(root));
const eitherSlash = (root: string): string => escapeRe(root).replaceAll("/", "\\\\{0,8}/");

function localPathRe(afterEscape: boolean): RegExp {
  const plain = rootsWith("/", `[^/${PATH_STOP}]+`);
  if (!afterEscape) return new RegExp(`(?<![\\w.~-])(?:${plain.join("|")})(?=[/${PATH_STOP}]|$)[^${PATH_STOP}]*`, "g");
  // The wide form keeps every root of the narrow form as it is and adds to them, so it replaces at
  // least what the narrow form does (238-R1-1, 238-R2-1). Added: the same roots with up to eight
  // backslashes before each slash, as quoted JSON may write a path (`\\/home\\/name`), with the
  // same directory-name class, so a name may open with a written-out escape there too (GitLab
  // #3287, #3314); and a backslash accepted after a root.
  const escaped = rootsWith("\\\\{0,8}/", `[^/${PATH_STOP}]+`);
  // A path may also open right after a written-out escape (a backslash and n, r, t, b, f, v or 0, a
  // \\xXX or a \\uXXXX): quoted JSON and test assertions carry line breaks that way, and the escape's
  // letters are not part of a word (GitLab #3271, 226-R1-3). Likewise right after a terminal control
  // sequence, raw or written out (a colour with `;` or `:` separators, an erase-line), whose closing
  // letter is not part of a word either (GitLab #3287, #3314).
  const control = "(?<=(?:\\x1b|\\\\(?:u001[bB]|x1[bB]|033|e))\\[[0-9;:?]*[A-Za-z])";
  const open = `(?:(?<![\\w.~-])|(?<=\\\\(?:[nrtbfv0]|x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}))|${control})`;
  // A run ends at a stop character, but this machine's own home or temp root may hold one (a space
  // in an account name). Met inside a run that opened earlier, such a root is taken whole, as the
  // narrow form takes it when the run opens there, in either spelling of its slashes (GitLab #3314,
  // 240-R1-1, 240-S1-1).
  const whole = ownStopRoots().map(eitherSlash);
  const rest = whole.length ? `(?:${whole.join("|")}|[^${PATH_STOP}])*` : `[^${PATH_STOP}]*`;
  // A bare `/home` or `/Users` directly before such a root must not take the root's first piece as
  // its own directory name, or the run would again end at the stop character.
  const bare = whole.length ? [`\\\\{0,8}/(?:Users|home|Volumes)(?=${whole.join("|")})`] : [];
  return new RegExp(`${open}(?:${[...bare, ...plain, ...escaped].join("|")})(?=[/\\\\${PATH_STOP}]|$)${rest}`, "g");
}

// The wide form as it was before GitLab #3314, kept unchanged: the check of the text to be sent also
// reads with it, to refuse and never to send. A new opening or a longer run can take a credential name
// this expression leaves standing (240-S2-1, 240-S3-1).
function legacyLocalPathRe(): RegExp {
  const plain = rootsWith("/", `[^/${PATH_STOP}]+`);
  const escaped = rootsWith("\\\\{0,8}/", `[^/\\\\${PATH_STOP}]+`);
  const colour = "(?<=(?:\\x1b|\\\\(?:u001[bB]|x1[bB]|033|e))\\[[0-9;]*m)";
  const open = `(?:(?<![\\w.~-])|(?<=\\\\(?:[nrtbfv0]|x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}))|${colour})`;
  return new RegExp(`${open}(?:${[...plain, ...escaped].join("|")})(?=[/\\\\${PATH_STOP}]|$)[^${PATH_STOP}]*`, "g");
}

// Such a root is also looked for on its own, wherever it stands and whatever follows it: a colon or a full stop after
// it, or a `/private` before it, otherwise leaves a shorter root to end the run at its space (GitLab #3319). Longest
// first, so a temp root inside the home directory wins.
function ownRootRe(): RegExp | undefined {
  const any = ownStopRoots().sort((a, b) => b.length - a.length).map(eitherSlash).join("|");
  return any ? new RegExp(`(?:${any})(?:${any}|[^${PATH_STOP}])*`, "g") : undefined;
}

const placeholderFor = (path: string): string => LOCAL_PATH + (/[.,:;!?]+$/.exec(path)?.[0] ?? "");

function replaceLocalPaths(text: string, afterEscape = true, re = localPathRe(afterEscape)): { text: string; count: number } {
  let count = 0;
  const out = text.replace(re, (path) => {
    count++;
    return placeholderFor(path);
  });
  return { text: out, count };
}

// The text to be sent: everything the wide form matches, joined with everything ownRootRe matches, so the second can
// only add to what is replaced.
function replaceForSend(text: string): { text: string; count: number } {
  const spans = [localPathRe(true), ownRootRe()].flatMap((re) => (re ? [...text.matchAll(re)].map((m) => ({ from: m.index, to: m.index + m[0].length })) : [])).sort((a, b) => a.from - b.from);
  const merged: { from: number; to: number }[] = [];
  for (const span of spans) {
    const top = merged.at(-1);
    if (top && span.from < top.to) top.to = Math.max(top.to, span.to);
    else merged.push(span);
  }
  let out = "";
  let at = 0;
  for (const { from, to } of merged) {
    out += text.slice(at, from) + placeholderFor(text.slice(from, to));
    at = to;
  }
  return { text: out + text.slice(at), count: merged.length };
}

// `core` is where the matched value ends; `to` also covers the rest of the line a rule hides. `name` is where the
// name that made it a value starts, for the rules that read one.
interface Hit { from: number; to: number; rule: string; core?: number; name?: number }
const HELD_VALUE = "this environment's credential value";

// An environment read whose own name is a credential name (`process.env.API_KEY`, `os.getenv("API_KEY")`),
// in any case. The match ends at the name; whatever follows on the line (a default argument, a fallback
// literal) is hidden with it.
const ENV_NAMED = /(?:process\.env|import\.meta\.env|os\.environ|Deno\.env)(?:\.get\(\s*["']([A-Za-z_]\w*)["']|\.([A-Za-z_]\w*)|\[\s*["']([A-Za-z_]\w*)["'])|(?<![\w$])(?:os\.getenv|System\.getenv|getenv|ENV\.fetch)\(\s*["']([A-Za-z_]\w*)["']|(?<![\w$.])ENV\[\s*["']([A-Za-z_]\w*)["']/g;

// The end of the line `at` sits on, from the line breaks of `text` read once (a text of many hits on one long line would
// otherwise search to its end from each hit).
let breaksRead: { text: string; at: number[] } | undefined;
function lineEnd(text: string, at: number): number {
  if (breaksRead?.text !== text) {
    const found: number[] = [];
    for (let i = text.indexOf("\n"); i >= 0; i = text.indexOf("\n", i + 1)) found.push(i);
    breaksRead = { text, at: found };
  }
  const breaks = breaksRead.at;
  let low = 0;
  let high = breaks.length;
  while (low < high) {
    const mid = (low + high) >> 1;
    if (breaks[mid]! >= at) high = mid;
    else low = mid + 1;
  }
  return breaks[low] ?? text.length;
}

// The name test is redact-secrets' own (environmentCredentialValues holds a value only under a credential
// name), so the two never disagree; a name ending in _KEY, _SECRET or _TOKEN counts as well.
const credentialName = (name: string): boolean => {
  const n = name.replaceAll("-", "_");
  return /_(?:KEY|SECRET|TOKEN)$/i.test(n) || environmentCredentialValues({ [n]: "xxxxxxxx" }).length > 0;
};

// The three expressions below stop at the first character of the value, and VALUE_REST reads the rest only for a
// credential name. A value runs to the next space, quote, comma or semicolon, so reading it whole for every name of an
// unbroken `a:b:c:` chain, each search restarting inside the last value, is quadratic (GitLab #3306).
const VALUE_REST = /[^\s"'`,;]*/y;
// Main's expression but for that last group. Apart from a bare file-and-line citation (isFileLineReference), a body it refused is refused here, so no
// change to the expression below can turn a refusal into a send (GitLab #2744: the first rewrite did, three rounds running, each time for another shape of name).
const LEGACY_ASSIGNMENT = /(?<![A-Za-z0-9_])(["']?)([A-Za-z_][\w.-]*)\1\s*(?::|=(?![=>]))\s*["'`]?(?:(?:Bearer|Basic|Token|Digest)\s+)?([^\s"'`,;])/dgi;
// The same shape read from the start of a run of name characters only, so it stays linear (GitLab #2744).
const ASSIGNMENT = /(?<![A-Za-z0-9_.-])(["']?)[.-]*(?:[0-9]\w*[.-]+)*([A-Za-z_][\w.-]*)\1\s*(?::|=(?![=>]))\s*["'`]?(?:(?:Bearer|Basic|Token|Digest)\s+)?([^\s"'`,;])/dgi;
// That shape, also reading an appending or defaulting assignment (`+=`, `?=`, `||=`, `??=`, `&&=`), and taking no
// scheme word that is itself assigned to, as in `config.yml:token = ["value"]` (GitLab #3320). It is a third source and
// never replaces the second: once it reads `opts += "`, the search goes on inside the quote of a `"--db-auth"` behind
// it, a name only the second then reads (327-R1-1, 327-S1-1).
const WIDENED_ASSIGNMENT = /(?<![A-Za-z0-9_.-])(["']?)[.-]*(?:[0-9]\w*[.-]+)*([A-Za-z_][\w.-]*)\1\s*(?::|(?:[+?]|\|\||\?\?|&&)?=(?![=>]))\s*["'`]?(?:(?:Bearer|Basic|Token|Digest)\s+(?!(?:[+?]|\|\||\?\?|&&)?[:=]))?([^\s"'`,;])/dgi;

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

// A file named with its line, `dir/name:400`, `name.ts.txt:400-420` or `name.cs:7:3`: the reference is a place, not a
// credential-named key with a value, whatever words the file name holds. The file is recognised by shape, with no read of the
// repository: the name follows a `/` that itself follows a path-name character (`src/name`, not `/name`, `//name` or
// `scheme://name`), or ends in a dot-extension of letters and digits that is not itself a credential name (`.ts`, `.pinned`,
// `.ts.txt`, but not `.password`). A bare word with no slash and no extension stays a key. The colon must follow the name with no
// space and a digit after it; the line is one number or two joined by `-` or `:`, each of at most six digits, optionally closed
// by `)`, `.`, `]` or `}`; and a `=`, `:=` or `:` after the line number makes it a name and value again, whether it follows at
// once or after spaces, commas, semicolons, closing brackets, quotes or backticks, so text joined to a citation by those is
// refused. Residual, sent on purpose: a numeric value of that shape (up to two numbers of six digits) on a file-shaped key is
// indistinguishable from a line reference.
const LINE_REFERENCE = /^\d{1,6}(?:[-:]\d{1,6})?[).\]}]*$/;
const FILE_EXTENSION = /\.([A-Za-z0-9]+)$/;
const NAME_AGAIN = /[\s,;)\]}"'`]*(?::|=)/y;
function isFileLineReference(text: string, m: RegExpMatchArray, to: number, clean: (from: number, to: number) => boolean): boolean {
  if (m[1] !== "" || !LINE_REFERENCE.test(text.slice(m.indices![3]![0], to))) return false;
  const [keyFrom, keyTo] = m.indices![2]!;
  if (text[keyTo] !== ":" || !/\d/.test(text[keyTo + 1] ?? "")) return false;
  // A citation that holds an invisible character in the original is not a bare citation, so it is not exempt.
  if (!clean(keyFrom, to)) return false;
  NAME_AGAIN.lastIndex = to;
  if (NAME_AGAIN.test(text)) return false;
  const ext = FILE_EXTENSION.exec(m[2]!)?.[1];
  return (text[keyFrom - 1] === "/" && /[\w.-]/.test(text[keyFrom - 2] ?? "")) || (ext !== undefined && !credentialName(ext));
}

// GitLab #3038: a format, control, combining or default-ignorable character between a name and its operator hides the
// assignment from the rules above and still reads as nothing on a page. Every body is read twice, as written and with those
// characters taken out, and a hit in either refuses; the stripped reading is only ever used to refuse, never to send.
const ALWAYS_CLEAN = (): boolean => true;
function strippedView(text: string): { text: string; clean: (from: number, to: number) => boolean } | undefined {
  const view = withoutInvisible(text, true);
  if (!view) return undefined;
  return { text: view.text, clean: (from, to) => view.kept[to - 1]! - view.kept[from]! === to - 1 - from };
}

function credentialHits(asWritten: string, secrets: readonly string[], clean: (from: number, to: number) => boolean = ALWAYS_CLEAN, below = true): { hits: Hit[]; shown: { from: number; to: number }[] | undefined } {
  // A body that holds a held value is read whole: blanking must never stand between a value and its match.
  const holdsHeld = secrets.some((s) => s !== "" && asWritten.includes(s));
  const text = holdsHeld ? asWritten : blankProse(asWritten, below);
  const hits: Hit[] = [];
  for (const source of [LEGACY_ASSIGNMENT, ASSIGNMENT, WIDENED_ASSIGNMENT]) {
    const re = new RegExp(source.source, source.flags);
    for (let m = re.exec(text); m !== null; m = re.exec(text)) {
      const from = m.indices![3]![0];
      // A name that is not a credential name does not use up its value: in `"line": "DB_AUTH=x"` the
      // value opens an assignment of its own, so the search goes on from the value's start (226-S3-2).
      if (!credentialName(m[2]!)) { re.lastIndex = Math.max(from, m.index + 1); continue; }
      VALUE_REST.lastIndex = from;
      VALUE_REST.exec(text);
      const to = (re.lastIndex = VALUE_REST.lastIndex);
      if (isFileLineReference(text, m, to, clean)) continue;
      hits.push({ from, to: Math.max(to, lineEnd(text, to)), rule: "credential-named value", core: to, name: m.indices![2]![0] });
    }
  }
  for (const value of dotenvValues(asWritten, below)) hits.push({ ...value, rule: "value after a dotenv file name" });
  for (const m of text.matchAll(ENV_NAMED)) {
    if (credentialName(m.slice(1).find((g) => g !== undefined)!)) hits.push({ from: m.index, to: lineEnd(text, m.index), rule: "credential-named environment read", core: m.index + m[0].length });
  }
  // The rules below judge a run by its own shape, so they read the text as written, never blanked.
  for (const m of asWritten.matchAll(VENDOR_PREFIX)) {
    if (/^npm_[a-z_]+$/.test(m[0])) continue;
    let from = m.index;
    let to = m.index + m[0].length;
    while (from > 0 && TOKEN_CHAR.test(text[from - 1]!)) from--;
    while (to < text.length && TOKEN_CHAR.test(text[to]!)) to++;
    hits.push({ from, to, rule: "vendor key prefix" });
  }
  for (const [re, sep] of BASE64_RUNS) for (const m of asWritten.matchAll(re)) if (!isCapitalIdentifier(m[0]) && base64RunCounts(m[0], sep)) hits.push({ from: m.index, to: m.index + m[0].length, rule: "base64 run of 32+" });
  for (const m of asWritten.matchAll(HEX_RUN)) if (!GIT_SHA.test(m[0])) hits.push({ from: m.index, to: m.index + m[0].length, rule: "hex run of key length" });
  // GitLab #3976: the redactor writes the `#` it redacts after as `?`, so both sides are lined up with `#` read
  // as `?`; every hidden run still comes out as a hit.
  const forRedactor = holdsHeld ? text : sectionLinksAsWords(text);
  const spansHidden = (held: readonly string[]): ReturnType<typeof replacedSpans> => replacedSpans(forRedactor.replaceAll("#", "?"), redactSecrets(forRedactor, held).replaceAll("#", "?"));
  const withHeld = spansHidden(secrets);
  const patterns = spansHidden([]);
  if (!withHeld || !patterns) return { hits: [...hits, { from: 0, to: text.length, rule: "redaction that could not be located" }], shown: undefined };
  for (const s of withHeld) {
    if (!patterns.some((p) => p.from === s.from && p.to === s.to)) hits.push({ ...s, rule: HELD_VALUE });
    else hits.push({ from: s.from, to: Math.max(s.to, lineEnd(text, s.to)), rule: "credential pattern", core: s.to });
  }
  return { hits, shown: withHeld };
}

// The refused body with every hit and every run redactSecrets replaces hidden, cut around each hit.
function excerpts(text: string, hits: Hit[], shown: { from: number; to: number }[] | undefined): string[] {
  if (!shown) return [`${[...new Set(hits.map((h) => h.rule))].join(", ")}: excerpt withheld: the redacted text could not be lined up with the original`];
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
  // Context stays on the hit's own line: a literal continued on the next line is never shown (519-S5-1).
  return marks.map((m) => {
    const from = Math.max(0, m.from - 40, masked.lastIndexOf("\n", m.from - 1) + 1);
    const next = masked.indexOf("\n", m.to);
    return `${m.rules}: "${masked.slice(from, Math.min(m.to + 40, next < 0 ? masked.length : next))}"`;
  });
}

// 283-R1-1: a local path is replaced whole, its file name with it, so a value written after `<path>/.env:` was
// posted beside the placeholder. This reading cuts each path to a stand-in folder and its last name, and reports
// the rules that fire on a name standing in one. It only ever refuses.
//
// The rules that keep no name position (a credential pattern, an environment read) are held against the body with
// its paths replaced (GitLab #3320): one that hides text outside every path here, and leaves it standing there,
// fired on a name the replacement took, as in `<path>:API_KEY "value"`. A hit that opens where a path opens is
// that path read as a value, so it counts only when nothing but marks parts it from the path before.
function rulesNamedInPaths(body: string, secrets: readonly string[], below: boolean): string[] {
  const paths: { from: number; to: number; toSent: number }[] = [];
  let shift = 0;
  let sentShift = 0;
  const cut = body.replace(localPathRe(false), (path: string, at: number) => {
    const sign = path.search(/[:=]/);
    const name = `p/${path.slice(path.lastIndexOf("/", sign < 0 ? path.length : sign) + 1)}`;
    const from = at + shift;
    shift += name.length - path.length;
    sentShift += placeholderFor(path).length - path.length;
    paths.push({ from, to: from + name.length, toSent: sentShift - shift });
    return name;
  });
  if (!paths.length) return [];
  const inPath = new Uint8Array(cut.length);
  for (const { from, to } of paths) inPath.fill(1, from, to);
  const { hits } = credentialHits(cut, secrets, ALWAYS_CLEAN, below);
  const named = hits.filter((h) => h.name !== undefined && inPath[h.name]);
  const namedOutside = new Set(paths.filter((p, i) => i === 0 || /\w/.test(cut.slice(paths[i - 1]!.to, p.from))).map((p) => p.from));
  const unnamed = hits.filter((h) => h.name === undefined && !namedOutside.has(h.from));
  if (!unnamed.length) return named.map((h) => h.rule);

  const read = replaceLocalPaths(body, false).text;
  // Hits opened less hits closed at each offset, and then a running count, so many hits on one long line stay linear.
  const edges = new Int32Array(read.length + 1);
  for (const h of credentialHits(read, secrets, ALWAYS_CLEAN, below).hits) { edges[h.from]!++; edges[h.to]!--; }
  const hidden = new Uint8Array(read.length);
  for (let i = 0, open = 0; i < read.length; i++) hidden[i] = (open += edges[i]!) > 0 ? 1 : 0;
  // exposed[k]: how many characters before k stand outside every path, are no bare closing mark and are not hidden in `read`.
  const exposed = new Uint32Array(cut.length + 1);
  for (let k = 0, next = 0, toSent = 0; k < cut.length; k++) {
    while (next < paths.length && paths[next]!.to <= k) toSent = paths[next++]!.toSent;
    exposed[k + 1] = exposed[k]! + (!inPath[k] && !hidden[k + toSent] && /[^\s"'`()[\]{}<>,;:.]/.test(cut[k]!) ? 1 : 0);
  }
  return [...named, ...unnamed.filter((h) => exposed[h.to]! > exposed[h.from]!)].map((h) => h.rule);
}

// Every body made publishable or the whole run refused: paths replaced, credential shapes refused.
// A held value that holds a quote, a backslash or a line break is written differently inside quoted
// JSON, so its escaped form is held as well (GitLab #3271).
function withEscapedForms(secrets: readonly string[]): string[] {
  return [...new Set(secrets.flatMap((s) => [s, JSON.stringify(s).slice(1, -1)]))];
}

// The four rules that judge text by the words around it. A key prefix, a key-length run, a held value
// and an unlocated redaction are never lifted.
const LIFTABLE = new Set(["credential-named value", "credential-named environment read", "credential pattern", "value after a dotenv file name"]);

// The hits left once the override's phrases are read. A phrase releases one hit only where one occurrence
// of it names everything that rule would hide there (bar the quote and comma that close a JSON string)
// and the matched value is itself a plain word; the rest of the text is judged as with no override. Each
// released occurrence is kept by where it starts, and each reason a covering phrase was not applied is
// kept for the refusal, which prints neither.
function afterOverride(text: string, hits: Hit[], phrases: readonly string[], released: Map<number, string>, denied: Set<string>): Hit[] {
  return hits.filter((hit) => {
    const reasons: string[] = [];
    for (const phrase of phrases) {
      for (let at = text.indexOf(phrase); at >= 0 && at < hit.to; at = text.indexOf(phrase, at + 1)) {
        const end = at + phrase.length;
        if (end <= hit.from) continue;
        if (!LIFTABLE.has(hit.rule)) reasons.push(`the rule "${hit.rule}" is never released`);
        else if (at > hit.from) reasons.push("the phrase starts after the matched value does");
        else if (!/^[",]*$/.test(text.slice(end, hit.to))) reasons.push("the rule hides to the end of the line and the phrase stops short of it");
        else if (!readsAsProse(text.slice(hit.from, hit.core ?? hit.to), "value")) reasons.push("the matched value is not a plain word");
        else {
          released.set(at, phrase);
          return false;
        }
      }
    }
    for (const reason of reasons) denied.add(reason);
    return true;
  });
}

function checkOverride({ by, phrases }: EgressOverride): void {
  if (!/^[^\r\n]{1,80}$/.test(by) || !by.trim()) throw new Error("an override names who invoked it, on one line of at most 80 characters");
  for (const phrase of phrases) {
    if (!phrase.trim() || /[\r\n]/.test(phrase)) throw new Error("an allowed phrase is one non-empty line");
    if (holdsKnownCredential(phrase) || !readsAsProse(phrase) || replaceLocalPaths(phrase).count) throw new Error("an allowed phrase is not prose (it holds a key shape, a mixed letter-and-digit run or a local path), so no override lifts it; it is not printed here");
  }
}

/** `lifted[i]` holds the phrases the override released in body i; the caller records them in what it posts. `laidOut` says each body is a verdict whose strings were already checked one by one. */
export function publishable(bodies: { id: string; body: string; fields?: ReviewFinding["fields"] }[], held: readonly string[], override?: EgressOverride, laidOut = false): { sent: string[]; rewritten: string[]; lifted?: string[][] } {
  if (override) {
    checkOverride(override);
    // The name is posted too, so it passes the same check as any other text.
    if (publishable([{ id: "allowed-by", body: override.by }], held).rewritten.length) throw new Error("the name of who invoked an override holds a local path");
  }
  const lifted: string[][] = [];
  const secrets = withEscapedForms(held);
  const refused: string[] = [];
  const rewritten: string[] = [];
  // A refused body made of named fields says which of them is refused on its own (GitLab #4017). Asked only
  // of a body already refused, for the wording of the refusal.
  const nameFields = (id: string, fields: ReviewFinding["fields"]): void => {
    if (!fields || !refused.some((line) => line.startsWith(`  ${id}: `))) return;
    const named = fields.filter(({ text }) => { try { publishable([{ id, body: text }], held, override); return false; } catch { return true; } });
    refused.push(`  ${named.length ? named.map((f) => `field ${f.name}`).join(", ") + ` of ${id} holds the refused text` : `no field of ${id} is refused on its own: the refused text runs across fields`}`);
  };
  const sent = bodies.map(({ id, body, fields }) => {
    const released = new Map<number, string>();
    const denied = new Set<string>();
    const { text, count } = replaceForSend(body);
    if (count) rewritten.push(`${id}: ${count} local path${count === 1 ? "" : "s"} replaced with ${LOCAL_PATH}`);
    // The rules read the body with only the paths that open at a word boundary replaced, as written
    // and with invisible characters taken out. A path runs on through `:name:` to the next space, so
    // one recognised after a written-out escape takes a credential name with it, and the value behind
    // it then reads as plain text (226-S3-1, 226-S4-1). Excerpts are cut from these readings alone.
    const read = replaceLocalPaths(body, false).text;
    const seen = strippedView(read);
    // No override in a body that carries a known key shape, a held value or an invisible character.
    const off = !override ? undefined : seen ? "an invisible character" : holdsKnownCredential(read) ? "a known key shape" : secrets.some((s) => s !== "" && body.includes(s)) ? "a held value" : undefined;
    const phrases = override && !off ? override.phrases : [];
    if (off && override!.phrases.some((p) => read.includes(p))) denied.add(`no override applies to a text holding ${off}`);
    // A held value with a path-shaped piece is cut by the path replacement and no longer matches
    // below (226-S1-3). Found by plain containment in the body as written, whatever pattern also
    // covers it (226-S2-2), and again with invisible characters taken out of both (226-R3-1). Such a
    // body gets this one line and no excerpt: around another hit, an excerpt would show the part of
    // the held value the replacement left (226-S2-1, 226-R3-2).
    const bare = strippedView(body)?.text ?? body;
    const bareRead = seen?.text ?? read;
    if (secrets.some((s) => s !== "" && body.includes(s) && !read.includes(s)) || withStrippedHeld(secrets, true).some((s) => s !== "" && bare.includes(s) && !bareRead.includes(s))) {
      refused.push(`  ${id}: ${HELD_VALUE}, in text a local-path replacement had cut; no excerpt is shown`);
      nameFields(id, fields);
      lifted.push([]);
      return text;
    }
    // No excerpt and no override: an excerpt cut from the other readings would not have this value hidden.
    const inPaths = [...new Set([...new Set([body, bare])].flatMap((b) => rulesNamedInPaths(b, secrets, !laidOut)))];
    if (inPaths.length) {
      refused.push(`  ${id}: ${inPaths.join(", ")}, after a name in a local path; no excerpt is shown`);
      nameFields(id, fields);
      lifted.push([]);
      return text;
    }
    const raw = credentialHits(read, secrets, ALWAYS_CLEAN, !laidOut);
    const { shown } = raw;
    const hits = afterOverride(read, raw.hits, phrases, released, denied);
    const again = seen ? credentialHits(seen.text, withStrippedHeld(secrets, true), seen.clean, !laidOut) : undefined;
    // An as-written excerpt hides only what the as-written reading recognised. When the reading
    // without invisible characters recognises something too, the as-written hits are named by rule
    // alone (226-R5-1).
    if (hits.length) refused.push(...(again?.hits.length ? [`${[...new Set(hits.map((h) => h.rule))].join(", ")}, in the text as written; no excerpt is shown`] : excerpts(read, hits, shown)).map((line) => `  ${id}: ${line}`));
    if (seen && again?.hits.length) refused.push(...excerpts(seen.text, again.hits, again.shown).map((line) => `  ${id}: (invisible characters taken out) ${line}`));
    // What is sent has more replaced than what was read. A hit that shows only there is named by
    // its rule, with no excerpt: around it, a name the replacement took no longer hides its value (226-S4-2).
    // One map for each reading checked: a phrase released in two of them stands at two offsets.
    const releasedLate: Map<number, string>[] = [];
    // Taking this machine's own root whole inside a run can take a credential name behind it too, so
    // the body is also read as the wide form read it before, where that name is left standing
    // (240-S2-1, 240-S3-1). The same holds for a root found on its own, so the wide form's own result is read as
    // well (GitLab #3319). A reading equal to `read` has been judged above.
    const views = [...new Set([text, replaceLocalPaths(body).text, replaceLocalPaths(body, true, legacyLocalPathRe()).text])].filter((view) => view !== read);
    if (views.length) {
      const late = views.flatMap((view) => {
        const releasedAsSent = new Map<number, string>();
        releasedLate.push(releasedAsSent);
        const sentView = strippedView(view);
        return [...afterOverride(view, credentialHits(view, secrets, ALWAYS_CLEAN, !laidOut).hits, phrases, releasedAsSent, denied), ...(sentView ? credentialHits(sentView.text, withStrippedHeld(secrets, true), sentView.clean, !laidOut).hits : [])];
      });
      if (late.length && !hits.length) refused.push(`  ${id}: ${[...new Set(late.map((h) => h.rule))].join(", ")}, in the text as it would be sent; no excerpt is shown`);
    }
    // The redactor hides a link's fragment whole, so an ordinary anchor the check does not excuse reads as a value.
    if (hits.some((h) => h.rule === "credential pattern" && read[h.from - 1] === "#")) refused.push(`  in ${id}, a link's #fragment was read as a value: if it holds no credential, drop the fragment from the link and run again`);
    nameFields(id, fields);
    if (refused.some((line) => line.startsWith(`  ${id}: `))) for (const reason of denied) refused.push(`  ${id}: an allowed phrase covers a match but was not applied: ${reason}`);
    // The readings hold the same words at different offsets, so a phrase is recorded as often as the
    // reading that released it most often did.
    const recorded = [...released.values()];
    for (const releasedAsSent of releasedLate) {
      for (const phrase of new Set(releasedAsSent.values())) {
        const more = [...releasedAsSent.values()].filter((p) => p === phrase).length - recorded.filter((p) => p === phrase).length;
        for (let i = 0; i < more; i++) recorded.push(phrase);
      }
    }
    lifted.push(recorded);
    return text;
  });
  if (refused.length) throw new Error(`refusing to publish to GitHub; nothing was sent. Each line names a finding, the rule that fired and the text around the match with the match hidden; reword those findings and run again, or, where a named phrase is only prose, pass --allow-phrase with --allowed-by:\n${refused.join("\n")}`);
  return override ? { sent, rewritten, lifted } : { sent, rewritten };
}

const withRecord = (body: string, override: EgressOverride | undefined, lifted: readonly string[] | undefined): string =>
  override && lifted?.length ? `${body}\n\n${overrideRecord(override.by, lifted)}` : body;

interface CommentNode { body: string; createdAt: string; viewerDidAuthor: boolean; authorAssociation: string; pullRequestReview: { state: string } | null }
interface ThreadNode { id: string; isResolved: boolean; comments: { totalCount: number; nodes: CommentNode[] } }
interface Thread { d: Discussion; resolved: boolean; pending: boolean; ours: boolean; foreignAnswers: string[]; ownAnswer?: string }

const TRUSTED_ASSOCIATIONS = new Set(["OWNER", "MEMBER", "COLLABORATOR"]);
const RESOLUTION_LINE = /^[^\S\n\r\u2028\u2029]*Resolution:/im;
const trusted = (c: CommentNode): boolean => c.viewerDidAuthor === true || TRUSTED_ASSOCIATIONS.has(c.authorAssociation);

function listThreads(api: GhApi, repo: GhRepo, pr: number): Thread[] {
  const nodes = pages((after) => pullRequestOf<"reviewThreads", Page<ThreadNode>>(api.graphql("threads", { ...repo, pr, after }), pr).reviewThreads);
  return nodes.map((t) => {
    // classifyThread reads the LAST Resolution reply, so a thread whose tail is not read would be
    // misclassified; fail rather than count it.
    if (t.comments.totalCount > t.comments.nodes.length) throw new Error(`review thread ${t.id} on #${pr} has ${t.comments.totalCount} comments; only ${t.comments.nodes.length} are read`);
    const [head, ...replies] = t.comments.nodes;
    const answer = replies.filter((c) => trusted(c) && RESOLUTION_LINE.test(c.body)).at(-1);
    return {
      d: { id: t.id, notes: [head, ...replies.filter(trusted)].filter((c): c is CommentNode => c !== undefined).map((c) => ({ body: c.body, created_at: c.createdAt })) },
      resolved: t.isResolved,
      pending: head?.pullRequestReview?.state === "PENDING",
      ours: head?.viewerDidAuthor === true,
      foreignAnswers: replies.filter((c) => !trusted(c) && RESOLUTION_LINE.test(c.body)).map((c) => c.authorAssociation),
      ...(answer?.viewerDidAuthor === true && answer.pullRequestReview?.state !== "PENDING" ? { ownAnswer: answer.body } : {}),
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

const asRead = (body: string): string => body.replaceAll("\r\n", "\n").trim();

const why = (x: unknown): string => (x instanceof Error ? x.message : String(x));

export function postFindingsGithub(api: GhApi, repo: GhRepo, pr: number, findings: ReviewFinding[], dryRun: boolean, secrets: readonly string[] = environmentCredentialValues(process.env), override?: EgressOverride): { posted: string[]; skipped: string[]; foreign: string[]; rewritten: string[] } {
  const threads = listThreads(api, repo, pr);
  const foreign = foreignOf(threads, pr);
  const { post, skipped } = planPosts(findings, threads.filter((t) => t.ours && !t.pending).map((t) => t.d));
  const { sent, rewritten, lifted } = publishable(post.map((f) => ({ id: f.id, body: threadBody(f), fields: f.fields })), secrets, override);
  const bodies = post.map((f, i) => ({ f, body: withRecord(sent[i]!, override, lifted?.[i]) }));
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
    try { api.graphql("discardReview", { review }); } catch (d) { throw new Error(`${why(e)}; the pending review ${review} holding this run's threads was not discarded either; if it is still pending, a later post refuses until it is submitted or discarded: ${why(d)}`); }
    throw e;
  }
  return { posted: post.map((f) => f.id), skipped, foreign, rewritten };
}

export function resolveFindingGithub(api: GhApi, repo: GhRepo, pr: number, id: string, reason: Resolution, text: string, secrets: readonly string[] = environmentCredentialValues(process.env), override?: EgressOverride): { rewritten: string[] } {
  const { sent: [checked], rewritten, lifted } = publishable([{ id, body: `Resolution: ${reason} ${text}`.trim() }], secrets, override);
  const body = withRecord(checked!, override, lifted?.[0]);
  const hit = listThreads(api, repo, pr).find((t) => t.ours && !t.pending && findingIdOf(t.d) === id);
  if (!hit) throw new Error(`no thread of yours for finding ${id} on pull request #${pr}`);
  // A run killed after its reply or its resolve landed is run again (GitLab #3912), so neither is sent a second time.
  if (hit.ownAnswer === undefined || asRead(hit.ownAnswer) !== asRead(body)) api.graphql("reply", { thread: hit.d.id, body });
  if (!hit.resolved) api.graphql("resolve", { thread: hit.d.id });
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
