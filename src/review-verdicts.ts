// Review verdicts, the gate's result and handoffs as pull-request comments another machine can read
// back (GitLab #3267).
//
// WHY. A verdict lives in a file on the machine that ran the review, so a supervisor elsewhere had to
// run the review again before `review-scope.ts gate` would pass. Posting the files as plain comments
// was tried on pull request 221 and blocked twice over: the repository is public, so a comment proves
// nothing about who reviewed (a stranger's comments passed the gate in a probe), and the gate's own
// JSON names the checkout and each verdict file by absolute path.
//
// So three rules hold here and nowhere else:
//   - every body goes through the same public-egress check as review threads (`publishable`): local
//     paths replaced, a credential shape refuses the whole post. A verdict is checked string by string
//     before it is serialised (sendJson says why);
//   - the gate's result is posted as a summary that never held a path (no `ruleData`, no `file`);
//   - a verdict is read back only from a comment whose author GitHub calls OWNER (the repository's
//     own account) and that was never edited, and only when exactly one such comment answers the pass, head and mode asked for.
//     None is an error and several is an error: a reader must never have to guess which one counts.

import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { environmentCredentialValues } from "./secret-redact.js";
import { HOST_ANSWER_TIMEOUT_SECONDS, killedRead } from "./rate-limit-retry.js";
import { deadlineOptions, killedWrite } from "./host-deadline.js";
import { overrideRecord, type EgressOverride } from "./review-egress-prose.js";
import { publishable, type GhRepo } from "./review-threads-github.js";

export interface PrComment { body: string; authorAssociation: string; login: string; edited: boolean; createdAt?: string }
export interface CommentsApi { list(repo: GhRepo, pr: number): PrComment[]; post(repo: GhRepo, pr: number, body: string): void }

const PAGE = 100;
const SHA_RE = /^[0-9a-f]{40}$/;
const WORD_RE = /^[a-z][a-z-]*$/;
const FENCE_OPEN = "~~~~json";
const FENCE_CLOSE = "~~~~";

function endpoint(repo: GhRepo, pr: number, query = ""): string {
  if (!Number.isInteger(pr) || pr <= 0) throw new Error(`refusing pull request number ${String(pr)}`);
  return `repos/${repo.owner}/${repo.name}/issues/${pr}/comments${query}`;
}

// `--hostname github.com` is fixed so a GH_HOST in the environment does not send the call elsewhere.
// The endpoint is built from a validated owner/name and an integer; a comment body travels only in a
// JSON `--input` file, never in argv. A post killed at the deadline may have landed, so it is reported as unknown.
export function createCommentsApi(bin = "gh", timeoutSeconds = HOST_ANSWER_TIMEOUT_SECONDS): CommentsApi {
  const run = (args: string[], method: "GET" | "POST", path: string): string => {
    try {
      return execFileSync(bin, ["api", "--hostname", "github.com", ...args], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, ...deadlineOptions(timeoutSeconds) });
    } catch (e) {
      throw method === "GET" ? killedRead(e, `gh api ${path}`, timeoutSeconds) : killedWrite(e, `gh api --method POST ${path}`, timeoutSeconds, "Run the same command again: it reads the pull request's comments first and does not post a verdict, gate summary or handoff that is already there.");
    }
  };
  return {
    list(repo, pr) {
      const out: PrComment[] = [];
      for (let page = 1; ; page++) {
        const path = endpoint(repo, pr, `?per_page=${PAGE}&page=${page}`);
        const rows = JSON.parse(run(["--method", "GET", path], "GET", path)) as { body?: string | null; author_association?: string; user?: { login?: string } | null; created_at?: string; updated_at?: string }[];
        for (const r of rows) out.push({ body: r.body ?? "", authorAssociation: r.author_association ?? "NONE", login: r.user?.login ?? "", edited: r.created_at === undefined || r.created_at !== r.updated_at, createdAt: r.created_at });
        if (rows.length < PAGE) return out;
      }
    },
    post(repo, pr, body) {
      const dir = mkdtempSync(join(tmpdir(), "review-verdicts-gh-"));
      try {
        const file = join(dir, "body.json");
        writeFileSync(file, JSON.stringify({ body }));
        const path = endpoint(repo, pr);
        run(["--method", "POST", path, "--input", file], "POST", path);
      } finally { rmSync(dir, { recursive: true, force: true }); }
    },
  };
}

interface VerdictKey { pass: string; head: string; mode: string }

// A defect or security verdict carries `mode` (review or confirm); an acceptance verdict and a sign-off
// carry none, and are keyed as `review` so every header has the same three words after the tag.
function keyOf(verdict: unknown): VerdictKey {
  const v = (typeof verdict === "object" && verdict !== null ? verdict : {}) as { pass?: unknown; reviewed_head_sha?: unknown; mode?: unknown };
  const pass = typeof v.pass === "string" ? v.pass : "";
  const head = typeof v.reviewed_head_sha === "string" ? v.reviewed_head_sha : "";
  const mode = v.mode === undefined ? "review" : typeof v.mode === "string" ? v.mode : "";
  if (!WORD_RE.test(pass)) throw new Error(`the verdict's "pass" is ${JSON.stringify(v.pass)}, not a review name`);
  if (!SHA_RE.test(head)) throw new Error(`the verdict's "reviewed_head_sha" is ${JSON.stringify(v.reviewed_head_sha)}, not a 40-character commit sha`);
  if (!WORD_RE.test(mode)) throw new Error(`the verdict's "mode" is ${JSON.stringify(v.mode)}, not a word`);
  return { pass, head, mode };
}

// The egress check reads `"pass": "<word>"` as a credential-named key and its value, and it is right
// to: nothing here may teach it an exception. So a posted verdict spells the key `review_kind`, and
// the read-back restores `pass`, the name the gate reads.
const POSTED_PASS = "review_kind";
function rekey(value: unknown, from: string, to: string): unknown {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return value;
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k === from ? to : k, v]));
}

const header = (k: VerdictKey): string => `REVIEW VERDICT ${k.pass} ${k.head} ${k.mode}`;
// OWNER is the account that owns the repository, the one account every operator works through. A
// member or an invited collaborator is a different account, so it is not enough here.
// An edited comment is not trusted either: GitHub lets anyone with write access edit another account's
// comment, the comment keeps its author, and the API does not say who edited it.
const trusted = (c: PrComment): boolean => c.authorAssociation === "OWNER" && !c.edited;
const firstLine = (body: string): string => body.split("\n", 1)[0]!.trimEnd();

function send(api: CommentsApi, repo: GhRepo, pr: number, id: string, body: string, secrets: readonly string[], override?: EgressOverride): string[] {
  const { sent: [text], rewritten, lifted } = publishable([{ id, body }], secrets, override);
  api.post(repo, pr, override && lifted?.[0]?.length ? `${text!}\n\n${overrideRecord(override.by, lifted[0])}` : text!);
  return rewritten;
}

// The egress check's rules are written for plain text (222-S1-1, 222-R1-1). Run on serialised JSON
// they miss a path after an escaped newline or tab and a held value that holds a quote, and a
// replacement inside an escaped string breaks the JSON. So every string and every key is checked
// decoded, one at a time, and the replaced text is what gets serialised. Two more checks then run,
// only to refuse and never on serialised text: each key by itself, and the whole verdict laid out decoded.
// Every line of pretty-printed JSON opens with a space, a bracket or a brace, so a tilde fence in a
// verdict's own text does not end the block early (the test with fences and tildes holds this).
const ORDINARY_VALUE = "abcd1234";

// JSON.stringify(value, null, 2), except that a string is written as it reads, not escaped.
function layout(v: unknown, pad: string): string {
  if (typeof v === "string") return `"${v}"`;
  if (Array.isArray(v)) return v.length ? `[\n${v.map((x) => `${pad}  ${layout(x, `${pad}  `)}`).join(",\n")}\n${pad}]` : "[]";
  if (typeof v === "object" && v !== null) {
    const entries = Object.entries(v);
    return entries.length ? `{\n${entries.map(([k, x]) => `${pad}  "${k}": ${layout(x, `${pad}  `)}`).join(",\n")}\n${pad}}` : "{}";
  }
  return String(v);
}

function sendJson(api: CommentsApi, repo: GhRepo, pr: number, head: string, value: unknown, secrets: readonly string[], override?: EgressOverride): string[] {
  const refused: string[] = [];
  const released: string[] = [];
  // A bad override is refused here, before the per-string catch below can fold it into a list of hits.
  publishable([], secrets, override);
  let replaced = 0;
  const text = (s: string, field: string): string => {
    try {
      const { sent: [out], rewritten, lifted } = publishable([{ id: `${head}, ${field}`, body: s }], secrets, override);
      released.push(...(lifted?.[0] ?? []));
      replaced += rewritten.length;
      return out!;
    } catch (e) { refused.push(e instanceof Error ? e.message.split("\n").slice(1).join("\n") : String(e)); return s; }
  };
  // A refusal names the field. A key that was itself refused is not repeated in the name of what sits under it.
  const walk = (v: unknown, at: string): unknown => {
    if (typeof v === "string") return text(v, at ? `field ${at}` : "the whole value");
    if (Array.isArray(v)) return v.map((x, i) => walk(x, `${at}[${i}]`));
    if (typeof v === "object" && v !== null) return Object.fromEntries(Object.entries(v).map(([k, child], i) => {
      const before = refused.length;
      const key = text(k, at ? `a key in field ${at}` : "a top-level key");
      const name = refused.length === before && /^\w+$/.test(key) ? key : `(key ${i + 1})`;
      return [key, walk(child, at ? `${at}.${name}` : name)];
    }));
    return v;
  };
  const clean = walk(value, "");
  // Only when every string passed (222-S2-1): a refusal prints the text around a match, and the
  // string's own refusal has already said what to reword.
  if (!refused.length) {
    const refuses = (body: string): string | undefined => {
      try {
        const whole = publishable([{ id: `${head}, the whole verdict read together`, body }], secrets, override, true);
        // The laid-out text repeats the occurrences already read string by string.
        released.push(...(whole.lifted?.[0] ?? []).filter((phrase) => !released.includes(phrase)));
        return whole.rewritten.length ? `  ${head}: a local path is still in the verdict after each string was checked; nothing was sent` : undefined;
      } catch (e) { return e instanceof Error ? e.message.split("\n").slice(1).join("\n") : String(e); }
    };
    // A key that makes an ordinary value refusable is a credential-named key, and is refused whatever
    // sits under it. Asked of the key alone, so the answer does not depend on how the real value is
    // written: unquoted, a rule that wants a quoted value missed `passphrase` (226-S1-1, 226-R1-1).
    const keys = (v: unknown): void => {
      if (Array.isArray(v)) return v.forEach(keys);
      if (typeof v !== "object" || v === null) return;
      for (const [k, child] of Object.entries(v)) {
        if (child !== "" && [`${JSON.stringify(k)}: "${ORDINARY_VALUE}"`, `${k}: ${ORDINARY_VALUE}`].some((probe) => { try { publishable([{ id: head, body: probe }], []); return false; } catch { return true; } })) refused.push(`  ${head}: credential-named key ${JSON.stringify(k)}: its value is not published, whatever it is`);
        keys(child);
      }
    };
    keys(clean);
    // Then the whole verdict once, laid out as it will be serialised but with every string written
    // decoded between its quotes. This sees what no single string and no key shows: a number in a
    // list that is a held value, and a flag next to its value in neighbouring strings (226-S1-2,
    // 226-R1-2). Decoded, because the rules read plain text: in serialised text an escape's letter in
    // front of a commit sha made a harmless verdict look like a key (GitLab #3273).
    const whole = refuses(layout(clean, ""));
    if (whole !== undefined) refused.push(whole);
  }
  const block = JSON.stringify(clean, null, 2);
  if (refused.length) throw new Error(`refusing to publish to GitHub; nothing was sent. Each line names the rule that fired and the text around the match with the match hidden; reword the verdict and run again, or, where a named phrase is only prose, pass --allow-phrase with --allowed-by:\n${[...new Set(refused)].join("\n")}`);
  // The record stands outside the block, so the verdict read back is the reviewer's own.
  const record = override && released.length ? [overrideRecord(override.by, released), ""] : [];
  api.post(repo, pr, [head, "", ...record, FENCE_OPEN, block, FENCE_CLOSE].join("\n"));
  return replaced ? [`${head}: local paths replaced in ${replaced} field${replaced === 1 ? "" : "s"}`] : [];
}

/** Posts one verdict. Refuses when a trusted comment already answers the same pass, head and mode. */
export function postVerdict(api: CommentsApi, repo: GhRepo, pr: number, verdict: unknown, secrets: readonly string[] = environmentCredentialValues(process.env), override?: EgressOverride): { header: string; rewritten: string[] } {
  const head = header(keyOf(verdict));
  if (api.list(repo, pr).some((c) => trusted(c) && firstLine(c.body) === head)) throw new Error(`a verdict comment "${head}" is already on pull request #${pr}; a second one would make the read-back refuse`);
  return { header: head, rewritten: sendJson(api, repo, pr, head, rekey(verdict, "pass", POSTED_PASS), secrets, override) };
}

/** Reads one verdict back, from a trusted author only, and returns the JSON text for a verdict file. */
export function fetchVerdict(api: CommentsApi, repo: GhRepo, pr: number, want: { pass: string; head: string; mode?: string }): { json: string; ignored: string[] } {
  const prefix = `REVIEW VERDICT ${want.pass} ${want.head}`;
  const matching = api.list(repo, pr).filter((c) => {
    const line = firstLine(c.body);
    return want.mode === undefined ? line.startsWith(`${prefix} `) : line === `${prefix} ${want.mode}`;
  });
  const owned = (c: PrComment): boolean => c.authorAssociation === "OWNER";
  const ignored = matching.filter((c) => !trusted(c)).map((c) => `${c.login || "an unknown author"} (${owned(c) ? "OWNER, edited after it was posted" : c.authorAssociation}): "${firstLine(c.body)}"`);
  const edited = matching.filter((c) => owned(c) && c.edited).length;
  const ours = matching.filter(trusted);
  const asked = `${prefix}${want.mode === undefined ? "" : ` ${want.mode}`}`;
  if (ours.length === 0 && edited) throw new Error(`the comment "${asked}" on pull request #${pr} was edited after it was posted, so it is not read; post the verdict again`);
  if (ours.length === 0) throw new Error(`no trusted comment "${asked}" on pull request #${pr}${ignored.length ? `; ${ignored.length} from untrusted authors ignored` : ""}`);
  if (ours.length > 1) throw new Error(`${ours.length} trusted comments answer "${asked}" on pull request #${pr} (${ours.map((c) => firstLine(c.body).slice(prefix.length + 1)).join(", ")}); name one with --mode`);
  const lines = ours[0]!.body.split("\n").map((l) => l.trimEnd());
  const open = lines.indexOf(FENCE_OPEN);
  const close = open < 0 ? -1 : lines.indexOf(FENCE_CLOSE, open + 1);
  if (close < 0) throw new Error(`the comment "${firstLine(ours[0]!.body)}" holds no verdict block`);
  const verdict = rekey(JSON.parse(lines.slice(open + 1, close).join("\n")), POSTED_PASS, "pass");
  const json = JSON.stringify(verdict, null, 2);
  const key = keyOf(verdict);
  if (firstLine(ours[0]!.body) !== header(key)) throw new Error(`the comment's first line says "${firstLine(ours[0]!.body)}" but its verdict says "${header(key)}"`);
  return { json: `${json}\n`, ignored };
}

/** The gate's result without the two fields that hold machine paths (`ruleData`, each review's `file`). */
export function gateSummary(gate: unknown): { head: string; summary: Record<string, unknown> } {
  const g = (typeof gate === "object" && gate !== null ? gate : {}) as Record<string, unknown>;
  const head = typeof g.head_sha === "string" ? g.head_sha : "";
  if (!SHA_RE.test(head)) throw new Error(`the gate result's "head_sha" is ${JSON.stringify(g.head_sha)}, not a 40-character commit sha`);
  const reviews = (Array.isArray(g.reviews) ? g.reviews : []).map((r) => {
    const { pass, reviewed_head_sha, binding, verdict, carried } = r as Record<string, unknown>;
    if (typeof pass !== "string" || !WORD_RE.test(pass)) throw new Error(`a review in the gate result has "pass" ${JSON.stringify(pass)}, not a review name`);
    return { [POSTED_PASS]: pass, reviewed_head_sha, binding, verdict, ...(carried === undefined ? {} : { carried }) };
  });
  const summary = { head_sha: head, closes: g.closes, tier: g.tier, reviews_required: g.reviews_required, operatorSignoff: g.operatorSignoff, missing: g.missing, blocking: g.blocking, ok: g.ok, reviews };
  return { head, summary };
}

// A post killed at its deadline may have landed (GitLab #3912), so a gate summary or handoff reads first: when the
// newest comment of its kind that the repository's own account wrote already holds this very body, nothing is posted.
function unlessPosted(api: CommentsApi, sameKind: (first: string) => boolean, found: () => void): CommentsApi {
  const asRead = (body: string): string => body.replaceAll("\r\n", "\n").trimEnd();
  return {
    list: (repo, pr) => api.list(repo, pr),
    post(repo, pr, body) {
      const newest = api.list(repo, pr).filter((c) => c.authorAssociation === "OWNER" && sameKind(firstLine(c.body))).at(-1);
      if (newest && !newest.edited && asRead(newest.body) === asRead(body)) return found();
      api.post(repo, pr, body);
    },
  };
}

export function postGate(api: CommentsApi, repo: GhRepo, pr: number, gate: unknown, secrets: readonly string[] = environmentCredentialValues(process.env)): { header: string; rewritten: string[]; alreadyPosted?: true } {
  const { head, summary } = gateSummary(gate);
  const header = `REVIEW GATE ${head}`;
  let already = false;
  const rewritten = sendJson(unlessPosted(api, (first) => first === header, () => { already = true; }), repo, pr, header, summary, secrets);
  return { header, rewritten, ...(already ? { alreadyPosted: true as const } : {}) };
}

export function postHandoff(api: CommentsApi, repo: GhRepo, pr: number, text: string, secrets: readonly string[] = environmentCredentialValues(process.env), override?: EgressOverride): { rewritten: string[]; alreadyPosted?: true } {
  if (!/^HANDOFF \d{4}-\d{2}-\d{2} \S/.test(firstLine(text))) throw new Error("a handoff's first line is `HANDOFF <date> <person>`");
  let already = false;
  const rewritten = send(unlessPosted(api, (first) => first.startsWith("HANDOFF "), () => { already = true; }), repo, pr, "handoff", text.trimEnd(), secrets, override);
  return { rewritten, ...(already ? { alreadyPosted: true as const } : {}) };
}

/** When each unedited handoff the repository's own account wrote was posted (GitLab #4353). */
export function handoffTimes(api: CommentsApi, repo: GhRepo, pr: number): string[] {
  return api.list(repo, pr).filter((c) => trusted(c) && firstLine(c.body).startsWith("HANDOFF ")).flatMap((c) => c.createdAt ?? []);
}

/** The newest handoff the repository's own account wrote, or undefined; refuses when that one was edited. */
export function readHandoff(api: CommentsApi, repo: GhRepo, pr: number): string | undefined {
  const newest = api.list(repo, pr).filter((c) => c.authorAssociation === "OWNER" && firstLine(c.body).startsWith("HANDOFF ")).at(-1);
  // 222-R2-1: an older handoff must not stand in for an edited newest one; the next session would work from superseded state.
  if (newest?.edited) throw new Error(`the newest handoff on pull request #${pr} was edited after it was posted, so it is not read; post it again as a new comment`);
  return newest?.body;
}
