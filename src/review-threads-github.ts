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
// The repository is public (519-S1-1). Every body sent is checked first: a credential-shaped value
// (redactSecrets, with this environment's credential values) or a home, scratch or temp path refuses
// the whole run, naming the finding, so the verdict is fixed rather than published redacted. A
// security-pass finding is published as its id, severity and files only; its text stays with the
// supervisor.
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

// The public-body check (519-S1-1). Placeholders only make the change visible: a changed body is refused,
// never sent.
const PRIVATE_PATH = /\/(?:Users|home)\/[^/\s`'"]+|\/private\/(?:var|tmp)\/|\/var\/folders\/|\/tmp\//g;

function redactForPublic(text: string, secrets: readonly string[]): string {
  let out = redactSecrets(text, secrets);
  for (const root of [homedir(), tmpdir()]) if (root.length > 1) out = out.split(`${root}/`).join("<private-path>/");
  return out.replace(PRIVATE_PATH, "<private-path>/");
}

function refuseUnpublishable(bodies: { id: string; body: string }[], secrets: readonly string[]): void {
  const refused = bodies.filter((b) => redactForPublic(b.body, secrets) !== b.body).map((b) => b.id);
  if (refused.length) throw new Error(`refusing to publish to GitHub: ${refused.join(", ")} carr${refused.length === 1 ? "ies" : "y"} a credential-shaped value or a home, scratch or temp path; reword the verdict or reply. Nothing was sent.`);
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

export function postFindingsGithub(api: GhApi, repo: GhRepo, pr: number, findings: ReviewFinding[], dryRun: boolean, secrets: readonly string[] = environmentCredentialValues(process.env)): { posted: string[]; skipped: string[]; foreign: string[] } {
  const threads = listThreads(api, repo, pr);
  const foreign = foreignOf(threads, pr);
  const { post, skipped } = planPosts(findings, threads.filter((t) => t.ours && !t.pending).map((t) => t.d));
  const bodies = post.map((f) => ({ f, body: threadBody(publicFinding(f)) }));
  refuseUnpublishable(bodies.map(({ f, body }) => ({ id: f.id, body })), secrets);
  if (dryRun || post.length === 0) return { posted: post.map((f) => f.id), skipped, foreign };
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
  return { posted: post.map((f) => f.id), skipped, foreign };
}

export function resolveFindingGithub(api: GhApi, repo: GhRepo, pr: number, id: string, reason: Resolution, text: string, secrets: readonly string[] = environmentCredentialValues(process.env)): void {
  const body = `Resolution: ${reason} ${text}`.trim();
  refuseUnpublishable([{ id, body }], secrets);
  const hit = listThreads(api, repo, pr).find((t) => t.ours && !t.pending && findingIdOf(t.d) === id);
  if (!hit) throw new Error(`no thread of yours for finding ${id} on pull request #${pr}`);
  api.graphql("reply", { thread: hit.d.id, body });
  api.graphql("resolve", { thread: hit.d.id });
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
