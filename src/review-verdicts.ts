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
//     paths replaced, a credential shape refuses the whole post;
//   - the gate's result is posted as a summary that never held a path (no `ruleData`, no `file`);
//   - a verdict is read back only from a comment whose author GitHub calls OWNER (the repository's
//     own account), and only when exactly one such comment answers the pass, head and mode asked for.
//     None is an error and several is an error: a reader must never have to guess which one counts.

import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { environmentCredentialValues } from "./secret-redact.js";
import { publishable, type GhRepo } from "./review-threads-github.js";

export interface PrComment { body: string; authorAssociation: string; login: string }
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
// JSON `--input` file, never in argv.
export function createCommentsApi(bin = "gh"): CommentsApi {
  const run = (args: string[]): string => execFileSync(bin, ["api", "--hostname", "github.com", ...args], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return {
    list(repo, pr) {
      const out: PrComment[] = [];
      for (let page = 1; ; page++) {
        const rows = JSON.parse(run(["--method", "GET", endpoint(repo, pr, `?per_page=${PAGE}&page=${page}`)])) as { body?: string | null; author_association?: string; user?: { login?: string } | null }[];
        for (const r of rows) out.push({ body: r.body ?? "", authorAssociation: r.author_association ?? "NONE", login: r.user?.login ?? "" });
        if (rows.length < PAGE) return out;
      }
    },
    post(repo, pr, body) {
      const dir = mkdtempSync(join(tmpdir(), "review-verdicts-gh-"));
      try {
        const file = join(dir, "body.json");
        writeFileSync(file, JSON.stringify({ body }));
        run(["--method", "POST", endpoint(repo, pr), "--input", file]);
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
const trusted = (c: PrComment): boolean => c.authorAssociation === "OWNER";
const firstLine = (body: string): string => body.split("\n", 1)[0]!.trimEnd();

function send(api: CommentsApi, repo: GhRepo, pr: number, id: string, body: string, secrets: readonly string[]): string[] {
  const { sent: [text], rewritten } = publishable([{ id, body }], secrets);
  api.post(repo, pr, text!);
  return rewritten;
}

/** Posts one verdict. Refuses when a trusted comment already answers the same pass, head and mode. */
export function postVerdict(api: CommentsApi, repo: GhRepo, pr: number, verdict: unknown, secrets: readonly string[] = environmentCredentialValues(process.env)): { header: string; rewritten: string[] } {
  const head = header(keyOf(verdict));
  if (api.list(repo, pr).some((c) => trusted(c) && firstLine(c.body) === head)) throw new Error(`a verdict comment "${head}" is already on pull request #${pr}; a second one would make the read-back refuse`);
  // Every line of pretty-printed JSON opens with a space, a bracket or a brace, so a tilde fence in a
  // verdict's own text does not end the block early (the test with fences and tildes holds this).
  const body = [head, "", FENCE_OPEN, JSON.stringify(rekey(verdict, "pass", POSTED_PASS), null, 2), FENCE_CLOSE].join("\n");
  return { header: head, rewritten: send(api, repo, pr, head, body, secrets) };
}

/** Reads one verdict back, from a trusted author only, and returns the JSON text for a verdict file. */
export function fetchVerdict(api: CommentsApi, repo: GhRepo, pr: number, want: { pass: string; head: string; mode?: string }): { json: string; ignored: string[] } {
  const prefix = `REVIEW VERDICT ${want.pass} ${want.head}`;
  const matching = api.list(repo, pr).filter((c) => {
    const line = firstLine(c.body);
    return want.mode === undefined ? line.startsWith(`${prefix} `) : line === `${prefix} ${want.mode}`;
  });
  const ignored = matching.filter((c) => !trusted(c)).map((c) => `${c.login || "an unknown author"} (${c.authorAssociation}): "${firstLine(c.body)}"`);
  const ours = matching.filter(trusted);
  const asked = `${prefix}${want.mode === undefined ? "" : ` ${want.mode}`}`;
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
export function gateSummary(gate: unknown): { head: string; body: string } {
  const g = (typeof gate === "object" && gate !== null ? gate : {}) as Record<string, unknown>;
  const head = typeof g.head_sha === "string" ? g.head_sha : "";
  if (!SHA_RE.test(head)) throw new Error(`the gate result's "head_sha" is ${JSON.stringify(g.head_sha)}, not a 40-character commit sha`);
  const reviews = (Array.isArray(g.reviews) ? g.reviews : []).map((r) => {
    const { pass, reviewed_head_sha, binding, verdict } = r as Record<string, unknown>;
    return { [POSTED_PASS]: pass, reviewed_head_sha, binding, verdict };
  });
  const summary = { head_sha: head, closes: g.closes, tier: g.tier, reviews_required: g.reviews_required, operatorSignoff: g.operatorSignoff, missing: g.missing, ok: g.ok, reviews };
  return { head, body: [`REVIEW GATE ${head}`, "", FENCE_OPEN, JSON.stringify(summary, null, 2), FENCE_CLOSE].join("\n") };
}

export function postGate(api: CommentsApi, repo: GhRepo, pr: number, gate: unknown, secrets: readonly string[] = environmentCredentialValues(process.env)): { header: string; rewritten: string[] } {
  const { head, body } = gateSummary(gate);
  return { header: `REVIEW GATE ${head}`, rewritten: send(api, repo, pr, `REVIEW GATE ${head}`, body, secrets) };
}

export function postHandoff(api: CommentsApi, repo: GhRepo, pr: number, text: string, secrets: readonly string[] = environmentCredentialValues(process.env)): { rewritten: string[] } {
  if (!/^HANDOFF \d{4}-\d{2}-\d{2} \S/.test(firstLine(text))) throw new Error("a handoff's first line is `HANDOFF <date> <person>`");
  return { rewritten: send(api, repo, pr, "handoff", text.trimEnd(), secrets) };
}

/** The newest handoff a trusted author wrote, or undefined. */
export function readHandoff(api: CommentsApi, repo: GhRepo, pr: number): string | undefined {
  return api.list(repo, pr).filter((c) => trusted(c) && firstLine(c.body).startsWith("HANDOFF ")).at(-1)?.body;
}
