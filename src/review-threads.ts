// Reviewer findings as merge-request threads (GitLab #1924). Reviewer agents are read-only and return
// a JSON verdict; the supervisor posts each blocking finding as a resolvable discussion, and a thread
// is answered by a reply whose `Resolution:` line uses the fixed vocabulary below, so answers can be
// counted. Two verdict shapes are accepted: the acceptance verifier's `blocking_concerns` and its partial or unmet `criteria`, and the
// defect/security reviewers' `findings` with stable ids (`<mr>-R<round>-<n>`, `<mr>-S<round>-<n>` for security).
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deadlineOptions, killedWrite } from "./host-deadline.js";
import { HOST_ANSWER_TIMEOUT_SECONDS, glabJsonReader } from "./rate-limit-retry.js";

export const RESOLUTIONS = ["fixed", "wrong", "intentional", "not-material"] as const;
export type Resolution = (typeof RESOLUTIONS)[number];

// `files` are the finding's instance files: a GitHub review thread hangs on a file of the diff, and
// one of these is the honest place for it when the pull request changes it (GitLab #2723). `severity`
// is the reviewer's own rating. `fields` are the parts of `body` that came from the verdict, each under its
// field's name there, so a refused public post can name the field (GitLab #4017).
export interface ReviewFinding { id: string; source: string; title: string; body: string; fields?: { name: string; text: string }[]; files?: string[]; severity?: string }

export interface GlabApi {
  get(path: string): unknown;
  send(method: "POST" | "PUT", path: string, body: unknown): unknown;
}

const MARKER_RE = /<!--\s*harvey-review-finding:\s*(\S+?)\s*-->/;
const RESOLUTION_RE = new RegExp(`^[^\\S\\n\\r\\u2028\\u2029]*Resolution:\\s*(${RESOLUTIONS.join("|")})\\b[ \\t]*(.*)$`, "im");

const markerFor = (id: string): string => `<!-- harvey-review-finding: ${id} -->`;

const hash8 = (s: string): string => createHash("sha256").update(s.trim()).digest("hex").slice(0, 8);

const str = (v: unknown): string => (typeof v === "string" ? v : JSON.stringify(v));

// An acceptance-verifier concern has no id, so its id is a content hash: the same concern reported
// again by a later verdict maps to the same thread instead of a duplicate.
export function parseVerdict(raw: unknown): ReviewFinding[] {
  if (typeof raw !== "object" || raw === null) throw new Error("verdict is not a JSON object");
  const v = raw as Record<string, unknown>;
  const mr = v.mr;
  if (typeof mr !== "number") throw new Error("verdict has no numeric `mr`");
  const out: ReviewFinding[] = [];
  if (Array.isArray(v.findings)) {
    const pass = typeof v.pass === "string" ? v.pass : "defect";
    for (const [n, f] of (v.findings as Record<string, unknown>[]).entries()) {
      if (f.severity === "pre-existing") continue; // reported so it gets an issue; never blocks this MR
      if (typeof f.id !== "string" || !/^\d+-[RS]\d+-\d+$/.test(f.id)) throw new Error(`finding without a stable id: ${JSON.stringify(f).slice(0, 120)}`);
      const located = Array.isArray(f.instances) ? (f.instances as { file: string; line: number }[]) : [];
      for (const i of located) if (!Number.isSafeInteger(i?.line) || i.line < 1 || typeof i.file !== "string") throw new Error(`finding ${f.id} has an instance without a string file and a positive integer line: ${JSON.stringify(i).slice(0, 120)}`);
      const instances = located.map((i) => `${i.file}:${i.line}`).join(", ");
      const parts: [string, string][] = [["class", `**${str(f.class)}**`], ["", ""], ["why", str(f.why)], ["instances", instances ? `\nInstances: ${instances}` : ""], ["fix", f.fix ? `\nFix: ${str(f.fix)}` : ""], ["confirmation", f.confirmation ? `\nConfirmation: ${str(f.confirmation)}` : ""]];
      const body = parts.map(([, text]) => text).join("\n").trim();
      const fields = parts.filter(([name, text]) => name && text).map(([name, text]) => ({ name: `findings[${n}].${name}`, text: text.trim() }));
      out.push({ id: f.id, source: `${pass}-reviewer`, title: str(f.class), body, fields, files: located.map((i) => i.file).filter((x): x is string => typeof x === "string"), severity: str(f.severity) });
    }
  }
  if (Array.isArray(v.blocking_concerns)) {
    for (const [n, c] of v.blocking_concerns.entries()) {
      const text = str(c);
      const id = `${mr}-V-${hash8(text)}`;
      out.push({ id, source: "acceptance-verifier", title: text.slice(0, 80), body: text, fields: [{ name: `blocking_concerns[${n}]`, text }] });
    }
  }
  // A partial or unmet criterion blocks the issue's close, and the acceptance verifier may leave
  // `blocking_concerns` empty (GitLab #1936). The criterion id hashes issue and index, not the
  // evidence, so a later verdict that rewords the evidence still maps to the same thread.
  const concerns = Array.isArray(v.blocking_concerns) ? v.blocking_concerns.map(str) : [];
  const issues = Array.isArray(v.issues) ? (v.issues as Record<string, unknown>[]) : [];
  for (const [i, issue] of issues.entries()) {
    for (const [j, crit] of (Array.isArray(issue.criteria) ? (issue.criteria as Record<string, unknown>[]) : []).entries()) {
      if (crit.verdict !== "partial" && crit.verdict !== "unmet") continue;
      const label = `#${str(issue.number)}.${str(crit.index)}`;
      // GitLab #1952: a concern restates a criterion only by naming it `#<issue>.<index>`, the form the
      // acceptance-verifier profile prescribes. "criterion 1" alone names no issue, so a concern about
      // another issue's criterion 1 would swallow this one's thread. Every verdict field that reaches the
      // pattern is escaped.
      const restated = new RegExp(`(?<!\\d)${label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?!\\d)`);
      if (concerns.some((t) => restated.test(t))) continue;
      const title = `Criterion ${label} is ${str(crit.verdict)}`;
      const text = crit.text ? `Criterion: ${str(crit.text)}\n` : "";
      const evidence = `Evidence: ${str(crit.evidence)}`;
      const fields = [["", `**${title}**`], [".text", text.trim()], [".evidence", evidence]].filter(([, t]) => t).map(([name, t]) => ({ name: `issues[${i}].criteria[${j}]${name}`, text: t! }));
      out.push({ id: `${mr}-C-${hash8(label)}`, source: "acceptance-verifier", title, body: `**${title}**\n\n${text}${evidence}`, fields });
    }
  }
  const seen = new Set<string>();
  for (const f of out) { if (seen.has(f.id)) throw new Error(`duplicate finding id ${f.id}`); seen.add(f.id); }
  return out;
}

export function threadBody(f: ReviewFinding): string {
  return [
    markerFor(f.id),
    `**Review finding ${f.id}** (${f.source})`,
    "",
    f.body,
    "",
    `Answer by replying with one line \`Resolution: ${RESOLUTIONS.join("|")}\` and a reason (a fix: \`Resolution: fixed <commit sha>\`), then resolve the thread. A fix alone is not counted: a thread resolved without that line is tallied as resolved-without-reason.`,
  ].join("\n");
}

interface Note { body?: string; system?: boolean; created_at?: string }
export interface Discussion { id: string; notes: Note[] }

export function findingIdOf(d: Discussion): string | undefined {
  return MARKER_RE.exec(d.notes[0]?.body ?? "")?.[1];
}

export function planPosts(findings: ReviewFinding[], existing: Discussion[]): { post: ReviewFinding[]; skipped: string[] } {
  const have = new Set(existing.map(findingIdOf).filter((x): x is string => x !== undefined));
  return { post: findings.filter((f) => !have.has(f.id)), skipped: findings.filter((f) => have.has(f.id)).map((f) => f.id) };
}

type Answer = Resolution | "open" | "resolved-without-reason";

interface ThreadRow { mrIid: number; id: string; createdAt: string; answer: Answer }

// A thread is answered by its LAST human reply carrying a Resolution line. A resolved thread with no
// such reply is counted separately: it is the gap the fixed vocabulary exists to close.
export function classifyThread(d: Discussion, resolved: boolean): Answer {
  for (const n of [...d.notes.slice(1)].reverse()) {
    if (n.system) continue;
    const m = RESOLUTION_RE.exec(n.body ?? "");
    if (m) return m[1]!.toLowerCase() as Resolution;
  }
  return resolved ? "resolved-without-reason" : "open";
}

export function countAnswers(rows: ThreadRow[], since: Date, until: Date): { total: number; byAnswer: Record<Answer, number>; threads: ThreadRow[] } {
  const byAnswer: Record<Answer, number> = { fixed: 0, wrong: 0, intentional: 0, "not-material": 0, open: 0, "resolved-without-reason": 0 };
  const threads = rows.filter((r) => { const t = Date.parse(r.createdAt); return t >= since.getTime() && t < until.getTime(); });
  for (const r of threads) byAnswer[r.answer]++;
  return { total: threads.length, byAnswer, threads };
}

export function formatCounts(c: ReturnType<typeof countAnswers>, since: Date, until: Date): string[] {
  const lines = [`review findings ${since.toISOString()} .. ${until.toISOString()}: ${c.total} thread(s)`];
  for (const [k, n] of Object.entries(c.byAnswer)) lines.push(`  ${k}: ${n}`);
  const noisy = c.byAnswer.wrong + c.byAnswer["not-material"];
  const answered = c.total - c.byAnswer.open - c.byAnswer["resolved-without-reason"];
  lines.push(answered > 0 ? `  noise (wrong + not-material) of answered: ${noisy}/${answered}` : "  noise: no answered threads in range");
  return lines;
}

const ALLOWED_PATH = /^projects\/:id\/merge_requests(\/\d+\/discussions(\/[0-9a-f]+(\/notes)?)?)?(\?[\w=&.:%-]*)?$/;

/** The paths one caller of createGlabApi may read and write, and what it says when a write has no answer. */
interface GlabScope { allowed: RegExp; tool: string; settle: string }
const THREADS: GlabScope = { allowed: ALLOWED_PATH, tool: "review-threads", settle: "Run the same command again: it reads the merge request's discussions first and does not send a thread or reply that is already there." };

// The body travels in a JSON file given to `--input`, never in `-f`/`-F`: glab substitutes `:id`
// style placeholders inside field values, so prose such as "the :id route" would be rewritten.
export function createGlabApi(bin = "glab", timeoutSeconds = HOST_ANSWER_TIMEOUT_SECONDS, scope: GlabScope = THREADS): GlabApi {
  const { allowed, tool, settle } = scope;
  const read = glabJsonReader(tool, { bin, timeoutSeconds });
  const run = (args: string[], write: string): unknown => {
    let out: string;
    try {
      out = execFileSync(bin, args, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, ...deadlineOptions(timeoutSeconds) });
    } catch (e) {
      throw killedWrite(e, write, timeoutSeconds, settle);
    }
    return out.trim() === "" ? null : JSON.parse(out);
  };
  return {
    get(path) {
      if (!allowed.test(path)) throw new Error(`refusing unexpected API path ${path}`);
      return read(path);
    },
    send(method, path, body) {
      if (!allowed.test(path)) throw new Error(`refusing unexpected API path ${path}`);
      const dir = mkdtempSync(join(tmpdir(), "review-threads-"));
      try {
        const file = join(dir, "body.json");
        writeFileSync(file, JSON.stringify(body));
        return run(["api", "--method", method, "-H", "Content-Type: application/json", "--input", file, path], `${method} ${path} (glab api)`);
      } finally { rmSync(dir, { recursive: true, force: true }); }
    },
  };
}

function listDiscussions(api: GlabApi, mr: number): { d: Discussion; resolved: boolean }[] {
  const out: { d: Discussion; resolved: boolean }[] = [];
  for (let page = 1; ; page++) {
    const rows = api.get(`projects/:id/merge_requests/${mr}/discussions?per_page=100&page=${page}`) as { id: string; notes: (Note & { resolvable?: boolean; resolved?: boolean })[] }[];
    for (const r of rows) out.push({ d: { id: r.id, notes: r.notes }, resolved: r.notes.some((n) => n.resolvable) && r.notes.filter((n) => n.resolvable).every((n) => n.resolved) });
    if (rows.length < 100) return out;
  }
}

export function postFindings(api: GlabApi, mr: number, findings: ReviewFinding[], dryRun: boolean): { posted: string[]; skipped: string[] } {
  const { post, skipped } = planPosts(findings, listDiscussions(api, mr).map((x) => x.d));
  if (!dryRun) for (const f of post) api.send("POST", `projects/:id/merge_requests/${mr}/discussions`, { body: threadBody(f) });
  return { posted: post.map((f) => f.id), skipped };
}

export function resolveFinding(api: GlabApi, mr: number, id: string, reason: Resolution, text: string): void {
  const hit = listDiscussions(api, mr).find((x) => findingIdOf(x.d) === id);
  if (!hit) throw new Error(`no thread for finding ${id} on !${mr}`);
  const body = `Resolution: ${reason} ${text}`.trim();
  // A run killed after its reply landed is run again (GitLab #3912): the newest answer already saying this is not repeated.
  const answered = hit.d.notes.slice(1).filter((n) => !n.system && RESOLUTION_RE.test(n.body ?? "")).at(-1)?.body?.trim() === body;
  if (!answered) api.send("POST", `projects/:id/merge_requests/${mr}/discussions/${hit.d.id}/notes`, { body });
  api.send("PUT", `projects/:id/merge_requests/${mr}/discussions/${hit.d.id}?resolved=true`, {});
}

export function mrsUpdatedSince(api: GlabApi, since: Date): number[] {
  const out: number[] = [];
  for (let page = 1; ; page++) {
    const rows = api.get(`projects/:id/merge_requests?state=all&updated_after=${since.toISOString()}&per_page=100&page=${page}`) as { iid: number }[];
    out.push(...rows.map((r) => r.iid));
    if (rows.length < 100) return out;
  }
}

export function collectRows(api: GlabApi, mrs: number[]): ThreadRow[] {
  return mrs.flatMap((mr) => listDiscussions(api, mr).flatMap(({ d, resolved }) => {
    const id = findingIdOf(d);
    return id ? [{ mrIid: mr, id, createdAt: d.notes[0]?.created_at ?? "", answer: classifyThread(d, resolved) }] : [];
  }));
}
