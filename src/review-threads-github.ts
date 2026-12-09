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
// the operator already holds on the pull request is refused rather than published with ours.
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { classifyThread, findingIdOf, planPosts, threadBody, type Discussion, type Resolution, type ReviewFinding } from "./review-threads.js";

interface GhRepo { owner: string; name: string }

// The allowlist: the only GraphQL documents this module sends. Every variable travels in the request
// body file, never in argv.
const DOCUMENTS = {
  threads: `query($owner:String!,$name:String!,$pr:Int!,$after:String){repository(owner:$owner,name:$name){pullRequest(number:$pr){reviewThreads(first:100,after:$after){pageInfo{hasNextPage endCursor} nodes{id isResolved comments(first:100){totalCount nodes{body createdAt pullRequestReview{state}}}}}}}}`,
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

interface ThreadNode { id: string; isResolved: boolean; comments: { totalCount: number; nodes: { body: string; createdAt: string; pullRequestReview: { state: string } | null }[] } }
interface Thread { d: Discussion; resolved: boolean; pending: boolean }

function listThreads(api: GhApi, repo: GhRepo, pr: number): Thread[] {
  const nodes = pages((after) => pullRequestOf<"reviewThreads", Page<ThreadNode>>(api.graphql("threads", { ...repo, pr, after }), pr).reviewThreads);
  return nodes.map((t) => {
    // classifyThread reads the LAST Resolution reply, so a thread whose tail is not read would be
    // misclassified; fail rather than count it.
    if (t.comments.totalCount > t.comments.nodes.length) throw new Error(`review thread ${t.id} on #${pr} has ${t.comments.totalCount} comments; only ${t.comments.nodes.length} are read`);
    return {
      d: { id: t.id, notes: t.comments.nodes.map((c) => ({ body: c.body, created_at: c.createdAt })) },
      resolved: t.isResolved,
      pending: t.comments.nodes[0]?.pullRequestReview?.state === "PENDING",
    };
  });
}

function anchorPath(f: ReviewFinding, changed: string[]): string {
  const own = (f.files ?? []).find((file) => changed.includes(file));
  const path = own ?? changed[0];
  if (path === undefined) throw new Error(`the pull request changes no file, so finding ${f.id} has nothing to hang a review thread on`);
  return path;
}

export function postFindingsGithub(api: GhApi, repo: GhRepo, pr: number, findings: ReviewFinding[], dryRun: boolean): { posted: string[]; skipped: string[] } {
  const { post, skipped } = planPosts(findings, listThreads(api, repo, pr).map((t) => t.d));
  if (dryRun || post.length === 0) return { posted: post.map((f) => f.id), skipped };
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
    for (const f of post) {
      const path = anchorPath(f, changed);
      const where = (f.files ?? []).includes(path) ? `Anchored on \`${path}\`, a file this finding names.` : `Anchored on \`${path}\`, the pull request's first changed file: this finding names no file the pull request changes.`;
      api.graphql("addThread", { review, path, body: `${threadBody(f)}\n\n${where}` });
    }
  } catch (e) {
    const why = (x: unknown): string => (x instanceof Error ? x.message : String(x));
    try { api.graphql("discardReview", { review }); } catch (d) { throw new Error(`${why(e)}; the pending review ${review} holding the threads added so far was not discarded either: ${why(d)}`); }
    throw e;
  }
  api.graphql("submitReview", { review });
  return { posted: post.map((f) => f.id), skipped };
}

export function resolveFindingGithub(api: GhApi, repo: GhRepo, pr: number, id: string, reason: Resolution, text: string): void {
  const hit = listThreads(api, repo, pr).find((t) => !t.pending && findingIdOf(t.d) === id);
  if (!hit) throw new Error(`no thread for finding ${id} on pull request #${pr}`);
  api.graphql("reply", { thread: hit.d.id, body: `Resolution: ${reason} ${text}`.trim() });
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
export function collectRowsGithub(api: GhApi, repo: GhRepo, prs: number[]): { mrIid: number; id: string; createdAt: string; answer: ReturnType<typeof classifyThread> }[] {
  return prs.flatMap((pr) => listThreads(api, repo, pr).flatMap(({ d, resolved, pending }) => {
    const id = findingIdOf(d);
    return id && !pending ? [{ mrIid: pr, id, createdAt: d.notes[0]?.created_at ?? "", answer: classifyThread(d, resolved) }] : [];
  }));
}
