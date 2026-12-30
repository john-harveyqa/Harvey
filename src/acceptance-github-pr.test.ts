// GitLab #2724: the acceptance gate for a GitHub pull request whose issues are on GitLab, driven through the
// production checkAcceptance and the unchanged GitLab tracker, with both hosts served over a stubbed HTTP GET.
import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
import { tarEntry, tarGz } from "./cli/testing/tar-gz.js";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { checkAcceptance, formatAcceptance } from "./acceptance-conservation.js";
import { dispositionedIssues, GitLabReadError, gitLabTracker, resolveProject, UNMERGED_ORDER } from "./acceptance-gitlab.js";
import {
  asyncGitLab, eventHead, formatPublicAcceptance, GitHubReadError, gitHubPulls, gitLabHttp, httpGet, gitLabReferencesOnGitHub, withGitHubVenues, type HttpGet, gitBlobId, testTitles } from "./acceptance-github-pr.js";

const GL = "https://gitlab.example/api/v4";
const GH = "https://api.github.example";
const REPO = "owner/widgets";
const HEAD = "b".repeat(40);

interface Issue { description: string; state?: "opened" | "closed"; labels?: string[]; notes?: string[]; related?: unknown[]; html?: string }
interface Pull { number: number; body: string; merged_at?: string | null }

/** Serves GitLab's project, issues, notes and related MRs, and GitHub's pull requests, paged as each host pages them. */
function hosts(issues: Record<number, Issue>, pulls: Pull[], override?: (url: string) => { status: number; text: string } | undefined) {
  const calls: string[] = [];
  const page = (url: URL, rows: unknown[]): string => {
    const per = Number(url.searchParams.get("per_page") ?? "20");
    const n = Number(url.searchParams.get("page") ?? "1");
    return JSON.stringify(rows.slice((n - 1) * per, n * per));
  };
  const get: HttpGet = async (raw, headers) => {
    calls.push(`${raw} ${headers.Authorization ?? "-"}`);
    const forced = override?.(raw);
    if (forced) return forced;
    const url = new URL(raw);
    const ok = (text: string) => ({ status: 200, text });
    if (raw.startsWith(GL) && url.pathname === new URL("../graphql", `${GL}/`).pathname) {
      // GitLab #2716: the rendered page, read over GraphQL by GET; an empty page adds no criterion.
      const wanted = /issue\(iid:"(\d+)"\)/.exec(url.searchParams.get("query") ?? "");
      const issue = wanted ? issues[Number(wanted[1])] : undefined;
      return ok(JSON.stringify({ data: { project: { issue: issue ? { description: issue.description, descriptionHtml: issue.html ?? "" } : null } } }));
    }
    if (raw.startsWith(GL)) {
      const path = url.pathname.slice(new URL(GL).pathname.length + 1);
      if (path === "projects/acme%2Fwidgets" || path === "projects/acme/widgets") return ok(JSON.stringify({ id: 42, path_with_namespace: "acme/widgets" }));
      const m = /^projects\/42\/issues\/(\d+)(\/notes|\/related_merge_requests)?$/.exec(path);
      const issue = m ? issues[Number(m[1])] : undefined;
      if (!m || !issue) return { status: 404, text: '{"message":"404 Not found"}' };
      if (m[2] === "/notes") return ok(page(url, (issue.notes ?? []).map((body, i) => ({ id: i + 1, body, system: false }))));
      if (m[2] === "/related_merge_requests") return ok(page(url, issue.related ?? []));
      return ok(JSON.stringify({ iid: Number(m[1]), state: issue.state ?? "opened", description: issue.description, labels: issue.labels ?? ["P2"], web_url: `https://gitlab.example/acme/widgets/-/issues/${m[1]}` }));
    }
    const shape = (p: Pull) => ({ number: p.number, body: p.body, head: { sha: HEAD }, merged_at: p.merged_at ?? null });
    const one = new RegExp(`^/repos/${REPO}/pulls/(\\d+)$`).exec(url.pathname);
    if (one) {
      const p = pulls.find((x) => x.number === Number(one[1]));
      return p ? ok(JSON.stringify(shape(p))) : { status: 404, text: '{"message":"Not Found"}' };
    }
    if (url.pathname === `/repos/${REPO}/pulls`) return ok(page(url, pulls.filter((p) => p.merged_at !== undefined).map(shape)));
    return { status: 404, text: "{}" };
  };
  return { get, calls };
}

const CRITERIA = (n: number, word = "holds"): string => `## Acceptance\n${Array.from({ length: n }, (_, i) => `- criterion ${i + 1} ${word}`).join("\n")}\n`;
const met = (issue: number, n: number): string => `ACCEPTANCE GitLab#${issue}.${n} met: \`src/acceptance-github-pr.test.ts\` covers criterion ${n}`;

/** The production path of `--forge gitlab --github-pr <n>`: the GitHub body, the HTTP-served tracker, the GitHub venues. */
async function gate(issues: Record<number, Issue>, pulls: Pull[], pr: number, override?: Parameters<typeof hosts>[2]) {
  const { get, calls } = hosts(issues, pulls, override);
  const gitlab = asyncGitLab(gitLabHttp(get, GL, "gl-token"));
  const github = gitHubPulls(get, GH, REPO, "gh-token");
  const project = await gitlab.settle(() => resolveProject(gitlab.api, "acme/widgets"));
  const tracker = gitLabTracker(gitlab.api, project);
  const lookup = withGitHubVenues(tracker.lookup, await github.mergedPullRequests(), REPO, pr);
  const snapshot = await github.pullRequest(pr);
  const hosted = gitLabReferencesOnGitHub(snapshot.body);
  const report = await gitlab.settle(() => checkAcceptance(hosted.body, lookup, project.path, undefined, {
    linkedCloses: dispositionedIssues(hosted.body, project.path), selfPr: `${REPO}#${pr}`, localOnly: true, bodyOrder: snapshot.mergedAt ?? UNMERGED_ORDER,
  }));
  return { report, problems: hosted.problems, calls };
}

describe("a GitLab issue is written GitLab#N in a GitHub pull request body (GitLab #2724)", () => {
  it("rewrites GitLab#N to the #N the parser reads, on every grammar line, keeping line numbers", () => {
    const body = ["intro", met(5, 1), "ACCEPTANCE GitLab#5.2 split: remainder GitLab#9", "ACCEPTANCE gitlab#6 no-stated-criteria: the bar", "follow-up: GitLab#10", "remainder: GitLab#11"].join("\n");
    const hosted = gitLabReferencesOnGitHub(body);
    expect(hosted.problems).toEqual([]);
    expect(hosted.body.split("\n")).toEqual(["intro", met(5, 1).replace("GitLab#", "#"), "ACCEPTANCE #5.2 split: remainder #9", "ACCEPTANCE #6 no-stated-criteria: the bar", "follow-up: #10", "remainder: #11"]);
  });

  it.each([
    ["a bare disposition", "ACCEPTANCE #5.1 met: `src/x.ts` holds", "#5"],
    ["GitLab #N with a space, which GitHub links", "ACCEPTANCE GitLab #5.1 met: `src/x.ts` holds", "#5"],
    ["a bare remainder inside a qualified split", "ACCEPTANCE GitLab#5.2 split: remainder #9", "#9"],
    ["a bare number in qualified evidence", "ACCEPTANCE GitLab#5.1 met: `src/x.ts` as on #12", "#12"],
    ["a bare follow-up", "follow-up: #10", "#10"],
    ["a bare remainder line", "remainder: #11", "#11"],
    ["a bare no-stated-criteria line", "ACCEPTANCE #6 no-stated-criteria: the bar", "#6"],
  ])("refuses %s and blanks it so nothing counts its number", (_name, line, bare) => {
    const hosted = gitLabReferencesOnGitHub(`head\n${line}\ntail`);
    expect(hosted.problems).toHaveLength(1);
    expect(hosted.problems[0]).toContain(`the PR body, line 2: ${bare} is not written GitLab#N`);
    expect(hosted.body).toBe("head\n\ntail");
  });

  it("refuses every closing keyword GitHub would act on, and none written GitLab#N", () => {
    const hosted = gitLabReferencesOnGitHub("Closes #5\nfixes owner/widgets#6\nresolves https://github.com/owner/widgets/issues/7\nCloses GitLab#8\n");
    expect(hosted.problems.map((p) => /closing reference (\S+)/.exec(p)?.[1])).toEqual(["#5", "owner/widgets#6", "https://github.com/owner/widgets/issues/7"]);
  });

  it("holds only lines the parser counts: fenced and hidden lines, prose and code spans are left alone", () => {
    const body = ["```", "ACCEPTANCE #5.1 met: quoted", "```", "<!--", "ACCEPTANCE #5.2 met: hidden", "-->", "See #12 and GitHub PR #3.", `${met(5, 1)} beside \`#13\``].join("\n");
    const hosted = gitLabReferencesOnGitHub(body);
    expect(hosted.problems).toEqual([]);
    expect(hosted.body.split("\n")[7]).toBe("ACCEPTANCE #5.1 met: `src/acceptance-github-pr.test.ts` covers criterion 1 beside `#13`");
  });
});

describe("the gate reads the pull request from GitHub and its issues from GitLab (GitLab #2724)", () => {
  it("passes a pull request whose GitLab#N lines map every criterion, and fails it with one dropped", async () => {
    const issues = { 5: { description: CRITERIA(2) } };
    const pass = await gate(issues, [{ number: 3, body: `refs GitLab#5\n${met(5, 1)}\n${met(5, 2)}\n` }], 3);
    expect(pass.report.ok, formatAcceptance(pass.report)).toBe(true);
    expect(pass.report.closes.map((c) => c.ref)).toEqual(["#5"]);
    const dropped = await gate(issues, [{ number: 3, body: `refs GitLab#5\n${met(5, 1)}\n` }], 3);
    expect(dropped.report.ok).toBe(false);
    expect(formatAcceptance(dropped.report)).toContain("5.2 [—] criterion 2 holds");
  });

  // GitLab #2716: the HTTP reader asks GraphQL for the page at `../graphql` from the REST root, which a URL parser
  // resolves to `/api/graphql`, with GitLab's token; the page's criteria are graded.
  it("reads the issue's rendered page over GraphQL and grades every criterion it shows", async () => {
    const rows = (JSON.parse(readFileSync(new URL("./__fixtures__/acceptance-page.json", import.meta.url), "utf8")) as { rows: { name: string; body: string; html: string }[] }).rows;
    const a1 = rows.find((r) => r.name.startsWith("A1 "))!;
    const issues = { 5: { description: a1.body, html: a1.html } };
    const one = await gate(issues, [{ number: 3, body: `${met(5, 1)}\n` }], 3);
    expect(one.report.ok, "main's one criterion is not enough: the page shows two").toBe(false);
    const both = await gate(issues, [{ number: 3, body: `${met(5, 1)}\n${met(5, 2)}\n` }], 3);
    expect(both.report.ok, formatAcceptance(both.report)).toBe(true);
    // The public log says criterion 2 is the page's own, by number and never by its text (19-R1-3).
    const shown = formatPublicAcceptance(both.report, "rerun");
    expect(shown).toContain("ℹ 1 criterion/criteria (5.2 to 5.2) shown only on GitLab's rendered page, numbered after the body's own");
    expect(shown).not.toContain("two");
    const pages = both.calls.filter((c) => c.includes("graphql?query="));
    expect(pages).toHaveLength(1);
    expect(new URL(pages[0]!.split(" ")[0]!).pathname).toBe("/api/graphql");
    expect(pages[0]!.endsWith("Bearer gl-token")).toBe(true);
  });

  it("reads every page of an issue's notes and related merge requests, and every page of merged pull requests", async () => {
    const notes = Array.from({ length: 150 }, (_, i) => `note ${i + 1}`);
    notes.push("ACCEPTANCE #5.2 met: `src/acceptance-github-pr.test.ts` covers criterion 2 in a note");
    const related = Array.from({ length: 101 }, (_, i) => ({ iid: i + 1, state: "closed", description: "", project_id: 42 }));
    const many: Pull[] = Array.from({ length: 120 }, (_, i) => ({ number: 100 + i, body: "unrelated", merged_at: "2026-12-01T00:00:00Z" }));
    many.push({ number: 300, body: `${met(5, 3)}\n`, merged_at: "2026-12-02T00:00:00Z" });
    const r = await gate({ 5: { description: CRITERIA(3), notes, related } }, [...many, { number: 3, body: `${met(5, 1)}\n` }], 3);
    expect(r.report.ok, formatAcceptance(r.report)).toBe(true);
    expect(r.calls.filter((c) => c.includes("/notes?")).map((c) => /[?&]page=(\d+)/.exec(c)?.[1])).toContain("2");
    expect(r.calls.filter((c) => c.includes("/related_merge_requests?")).map((c) => /[?&]page=(\d+)/.exec(c)?.[1])).toContain("2");
    expect(r.calls.filter((c) => c.includes("/pulls?")).map((c) => /[?&]page=(\d+)/.exec(c)?.[1])).toEqual(["1", "2"]);
    expect(r.report.venuesContributing).toEqual(expect.arrayContaining([`linked PR ${REPO}#300`]));
  });

  it("sends each host its own token and nothing else", async () => {
    const r = await gate({ 5: { description: CRITERIA(1) } }, [{ number: 3, body: `${met(5, 1)}\n` }], 3);
    expect(r.calls.filter((c) => c.startsWith(GL)).every((c) => c.endsWith("Bearer gl-token"))).toBe(true);
    expect(r.calls.filter((c) => c.startsWith(GH)).every((c) => c.endsWith("Bearer gh-token"))).toBe(true);
  });

  // Several issues and several merged pull requests in one run, in both orders of GitHub's list: a venue is
  // attached to an issue only when it dispositions that issue, so the verdict of one issue never leaks to another.
  it.each([["oldest first"], ["newest first"]])("attaches each merged pull request only to the issues it dispositions, %s", async (order) => {
    const issues = { 5: { description: CRITERIA(2) }, 6: { description: CRITERIA(2) } };
    const merged: Pull[] = [
      { number: 10, body: `${met(5, 2)}\n`, merged_at: "2026-12-01T00:00:00Z" },
      { number: 11, body: `${met(6, 2)}\n`, merged_at: "2026-12-02T00:00:00Z" },
    ];
    const list = order === "oldest first" ? merged : [...merged].reverse();
    const body = { number: 3, body: `${met(5, 1)}\n${met(6, 1)}\n` };
    const both = await gate(issues, [...list, body], 3);
    expect(Object.fromEntries(both.report.issues.map((i) => [i.issue, i.ok])), formatAcceptance(both.report)).toEqual({ 5: true, 6: true });
    expect([...both.report.venuesContributing].sort()).toEqual(["the PR body", `linked PR ${REPO}#10`, `linked PR ${REPO}#11`].sort());
    // Without #11, issue 6 loses its second criterion and issue 5 keeps #10's: neither verdict leaks into the other.
    const one = await gate(issues, [...list.filter((p) => p.number !== 11), body], 3);
    expect(Object.fromEntries(one.report.issues.map((i) => [i.issue, i.ok]))).toEqual({ 5: true, 6: false });
  });

  it("an unmerged pull request's line supersedes an earlier merged pull request's line for the same criterion", async () => {
    const issues = { 5: { description: CRITERIA(1) } };
    const r = await gate(issues, [{ number: 10, body: `${met(5, 1)}\n`, merged_at: "2026-12-01T00:00:00Z" }, { number: 3, body: `${met(5, 1)}\n` }], 3);
    expect(r.report.ok, formatAcceptance(r.report)).toBe(true);
    expect(formatAcceptance(r.report)).toContain(`LATER MR SUPERSEDES (GitLab #1385): this \`met\`, from the latest MR (an unmerged MR under test counts as latest), retires the \`met\` line at linked PR ${REPO}#10`);
  });

  // GitLab #3573: a merged change dispositioned both lists of an issue. Its lines for the second one named criteria the
  // reader did not list, and failed every later pull request for the issue.
  it("a merged change that numbered a second Acceptance list does not fail a later pull request that maps every criterion", async () => {
    const two = `\`\`\`\`text\n## One\n\n#${CRITERIA(3)}\n## Two\n\n#${CRITERIA(3, "second")}\`\`\`\`\n`;
    const six = [1, 2, 3, 4, 5, 6].map((n) => met(5, n));
    const mr = { iid: 166, state: "merged", merged_at: "2026-12-01T00:00:00Z", project_id: 42, description: six.join("\n").replace(/GitLab#/g, "#") };
    const issues = { 5: { description: two, related: [mr] } };
    const later = await gate(issues, [{ number: 3, body: six.join("\n") }], 3);
    expect(later.report.venuesContributing).toEqual(["the PR body", "linked PR !166"]);
    expect(later.report.ok, formatAcceptance(later.report)).toBe(true);
    const shown = formatPublicAcceptance(later.report, "rerun");
    expect(shown).toContain("✓ GitLab#5: 6/6 criteria dispositioned");
    expect(shown).toContain("ℹ 2 Acceptance lists in the issue body, numbered on in order: 5.1 to 5.3, 5.4 to 5.6");
    // The first list's lines alone do not account for the issue.
    const half = await gate({ 5: { description: two } }, [{ number: 3, body: six.slice(0, 3).join("\n") }], 3);
    expect(half.report.issues[0]!.criteria.filter((c) => c.problems.length > 0).map((c) => c.index)).toEqual([4, 5, 6]);
  });

  it("does not read the pull request under test as its own linked venue once it is merged", async () => {
    const r = await gate({ 5: { description: CRITERIA(1) } }, [{ number: 3, body: `${met(5, 1)}\n`, merged_at: "2026-12-01T00:00:00Z" }], 3);
    expect(r.report.ok, formatAcceptance(r.report)).toBe(true);
    expect(r.report.venuesContributing).toEqual(["the PR body"]);
  });

  it("holds follow-ups written GitLab#N to an open, rated GitLab issue", async () => {
    const issues = { 5: { description: CRITERIA(1) }, 8: { description: "x", state: "closed" as const }, 9: { description: "x", labels: ["sonnet"] } };
    const r = await gate(issues, [{ number: 3, body: `${met(5, 1)}\nfollow-up: GitLab#8\nfollow-up: GitLab#9\nfollow-up: GitLab#404\n` }], 3);
    expect(r.report.ok).toBe(false);
    const text = formatAcceptance(r.report);
    expect(text).toContain("#8 is CLOSED");
    expect(text).toContain("#9 carries no priority label");
    expect(text).toContain("#404 does not exist");
  });

  it.each([
    ["GitLab answering 401", (u: string) => (u.startsWith(GL) && u.includes("/issues/5") ? { status: 401, text: '{"message":"401 Unauthorized"}' } : undefined), GitLabReadError],
    ["a GitLab project that does not exist", (u: string) => (u.includes("projects/acme") ? { status: 404, text: '{"message":"404 Project Not Found"}' } : undefined), GitLabReadError],
    ["GitHub answering 403", (u: string) => (u.startsWith(GH) && u.includes("/pulls?") ? { status: 403, text: "{}" } : undefined), GitHubReadError],
    ["GitHub answering text that is not JSON", (u: string) => (u.startsWith(GH) && u.endsWith("/pulls/3") ? { status: 200, text: "<html>" } : undefined), GitHubReadError],
  ])("stops the run, never a pass, on %s", async (_name, override, kind) => {
    await expect(gate({ 5: { description: CRITERIA(1) } }, [{ number: 3, body: `${met(5, 1)}\n` }], 3, override)).rejects.toBeInstanceOf(kind);
  });

  it("stops at the read cap with a GitLabReadError, the error the CLI turns into exit 2 (522-R1-1)", async () => {
    let reads = 0;
    const capped = (n: number) => {
      const gitlab = asyncGitLab(async () => {
        reads++;
        return { status: 0, stdout: "{}", stderr: "" };
      }, 5);
      return gitlab.settle(() => {
        for (let i = 0; i < n; i++) gitlab.api(`projects/42/issues/${i}`);
        return "scored";
      });
    };
    await expect(capped(6)).rejects.toThrow(new GitLabReadError("more than 5 GitLab reads; refusing a partial read"));
    expect(reads).toBe(5);
    await expect(capped(5)).resolves.toBe("scored");
  });

  it("refuses a 51st page of merged pull requests rather than scoring a partial list", async () => {
    const full = async () => ({ status: 200, text: JSON.stringify(Array.from({ length: 100 }, (_, i) => ({ number: i + 1, body: "", head: { sha: HEAD }, merged_at: "2026-12-01T00:00:00Z" }))) });
    await expect(gitHubPulls(full, GH, REPO, undefined).mergedPullRequests()).rejects.toThrow("more than 50 pages");
  });
});

describe("the pull_request event binds the verdict to its source head (GitLab #2724)", () => {
  const head = { sha: HEAD.toUpperCase(), repo: { full_name: "owner/widgets" } };
  const event = (over: Record<string, unknown> = {}) => JSON.stringify({ action: "edited", number: 3, repository: { full_name: "Owner/Widgets", default_branch: "main" }, pull_request: { head, base: { ref: "main" } }, ...over });
  it("reads the head off this repository's pull_request or pull_request_target event, and nothing off any other event", () => {
    expect(eventHead({ GITHUB_EVENT_NAME: "pull_request", GITHUB_EVENT_PATH: "e" }, () => event(), REPO, 3)).toEqual({ head: HEAD, action: "edited" });
    expect(eventHead({ GITHUB_EVENT_NAME: "pull_request_target", GITHUB_EVENT_PATH: "e" }, () => event(), REPO, 3)).toEqual({ head: HEAD, action: "edited" });
    expect(eventHead({ GITHUB_EVENT_NAME: "push", GITHUB_EVENT_PATH: "e" }, () => event(), REPO, 3)).toBeUndefined();
  });
  it.each([
    ["a fork", { full_name: "stranger/widgets" }, 'comes from "stranger/widgets", not owner/widgets'],
    ["no head repository (a deleted fork)", null, "comes from a repository the event does not name"],
  ])("refuses a pull request whose head branch lives in %s, on either event", (_name, repo, message) => {
    const text = event({ pull_request: { head: { sha: HEAD, repo } } });
    for (const name of ["pull_request", "pull_request_target"]) {
      expect(() => eventHead({ GITHUB_EVENT_NAME: name, GITHUB_EVENT_PATH: "e" }, () => text, REPO, 3)).toThrow(message);
    }
  });
  it.each([
    ["a branch stacked on another (522-S2-1)", event({ pull_request: { head, base: { ref: "feature/x" } } }), 'targets "feature/x", not the default branch "main"'],
    ["a base branch the event does not name", event({ pull_request: { head } }), "targets a base branch the event does not name"],
    ["no default branch", event({ repository: { full_name: "owner/widgets" } }), "the event does not name it"],
    ["a default branch other than main, with the pull request into main", event({ repository: { full_name: "owner/widgets", default_branch: "trunk" } }), 'targets "main", not the default branch "trunk"'],
  ])("refuses a pull request into %s, on either event", (_name, text, message) => {
    for (const name of ["pull_request", "pull_request_target"]) {
      expect(() => eventHead({ GITHUB_EVENT_NAME: name, GITHUB_EVENT_PATH: "e" }, () => text, REPO, 3)).toThrow(message);
    }
  });
  it.each([
    ["another pull request", event({ number: 4 })],
    ["another repository", event({ repository: { full_name: "other/widgets" } })],
    ["no head", event({ pull_request: {} })],
    ["unreadable JSON", "{"],
  ])("refuses an event naming %s", (_name, text) => {
    expect(() => eventHead({ GITHUB_EVENT_NAME: "pull_request", GITHUB_EVENT_PATH: "e" }, () => text, REPO, 3)).toThrow(GitHubReadError);
  });
});

describe("met evidence is checked against the pull request's head, read from GitHub as data (GitLab #2724)", () => {
  const b64 = (s: string): string => JSON.stringify({ encoding: "base64", content: Buffer.from(s).toString("base64") });
  /** git's blob id, computed here so that building a fixture calls no production code. */
  const blobOf = (s: string): string => createHash("sha1").update(`blob ${Buffer.byteLength(s)}\0${s}`).digest("hex");
  const titled = (title: string): string => `it("${title}", () => {});`;
  interface HeadOpts { tree?: string[]; truncated?: boolean; contents?: Record<string, string>; noBlobId?: string; size?: { path: string; bytes?: number }; symlink?: string; archive?: Buffer }
  /** The head tree and the blob of each file in it, as GitHub serves them. */
  function headHost(opts: HeadOpts = {}) {
    const contents: Record<string, string> = {
      "package.json": '{"scripts":{"verify":"x"}}',
      "src/new.test.ts": titled("a title only the head carries"),
      "src/kept.test.ts": titled("a title the base and head share"),
      "src/edited.test.ts": titled("the edited title at the head"),
      // Not changed by the pull request: the default branch moved it after the branch was cut (GitLab #3963).
      "src/moved-on.test.ts": titled("a title the head still carries"),
      ...opts.contents,
    };
    const tree = opts.tree ?? ["src", "src/new.ts", "src/new.test.ts", "src/kept.test.ts", "src/edited.test.ts", "src/moved-on.test.ts", "package.json", ".github"];
    const calls: string[] = [];
    const get: HttpGet = async (raw, _headers, maxBytes) => {
      calls.push(raw);
      const url = new URL(raw);
      if (url.pathname === `/repos/${REPO}/tarball/${HEAD}`) {
        const held = tree.filter((path) => path in contents && path !== opts.symlink).map((path) => [path, contents[path]!]);
        return { status: 200, text: "", ...(maxBytes === undefined ? {} : { bytes: opts.archive ?? tarGz(Object.fromEntries(held)) }) };
      }
      const ok = (text: string) => ({ status: 200, text });
      if (url.pathname === `/repos/${REPO}/git/trees/${HEAD}` && url.searchParams.get("recursive") === "1") {
        return ok(JSON.stringify({ truncated: opts.truncated ?? false, tree: tree.map((path) => ({ path, type: path.includes(".") ? "blob" : "tree", ...(path === opts.noBlobId ? {} : { sha: blobOf(contents[path] ?? path) }), ...(path === opts.symlink ? { mode: "120000" } : {}), ...(path !== opts.size?.path ? { size: 100 } : opts.size.bytes === undefined ? {} : { size: opts.size.bytes }) })) }));
      }
      const file = new RegExp(`^/repos/${REPO}/contents/(.+)$`).exec(url.pathname)?.[1];
      if (url.searchParams.get("ref") === HEAD && file !== undefined && file in contents) return ok(b64(contents[file]!));
      return { status: 404, text: "{}" };
    };
    const archives = () => calls.filter((c) => c.includes("/tarball/")).length;
    return { get, calls, archives };
  }
  /** The checkout's test files by blob id: kept as at the head, two older copies, and one the head deleted. */
  const base = new Map<string, string[]>(
    ["a title the base and head share", "the edited title at the base", "a title the checkout alone holds", "a title the head deleted"].map((title) => [blobOf(titled(title)), [title]]),
  );

  const at = (host: ReturnType<typeof headHost>, checkout = base) => gitHubPulls(host.get, GH, REPO, undefined).evidenceAt(HEAD, checkout);
  /** Scores one `met` line as the CLI does, through the reads it asks for. */
  async function score(world: Awaited<ReturnType<typeof at>>, evidence: string): Promise<boolean> {
    const { get } = hosts({ 5: { description: CRITERIA(1) } }, []);
    const gitlab = asyncGitLab(gitLabHttp(get, GL, "gl-token"));
    const tracker = gitLabTracker(gitlab.api, await gitlab.settle(() => resolveProject(gitlab.api, "acme/widgets")));
    const body = `ACCEPTANCE #5.1 met: ${evidence}\n`;
    const r = await world.settle(() => gitlab.settle(() => checkAcceptance(body, tracker.lookup, "acme/widgets", world, { linkedCloses: dispositionedIssues(body, "acme/widgets"), localOnly: true, bodyOrder: UNMERGED_ORDER })));
    expect(r.noop).toBe(false);
    return r.ok;
  }

  it("holds paths and scripts to the head", async () => {
    const world = await at(headHost());
    expect(world.pathExists("src/new.ts")).toBe(true);
    expect(world.pathExists("./src/")).toBe(true);
    expect(world.pathExists("src/cli/validate-acceptance.ts")).toBe(false);
    expect([...world.topLevelEntries].sort()).toEqual(["package.json", "src"]);
    expect([...world.scripts]).toEqual(["verify"]);
  });

  it.each([
    ["src/new.ts", "`src/new.ts` holds the change", true],
    ["a path the head lacks", "`src/cli/validate-acceptance.ts` holds the change", false],
    ["a title only the head carries", '"a title only the head carries" passes', true],
    ["the edited title at the head", '"the edited title at the head" passes', true],
    ["a title the head still carries", '"a title the head still carries" passes', true],
    ["a title the head deleted", '"a title the head deleted" passes', false],
    ["a title the checkout alone holds", '"a title the checkout alone holds" passes', false],
    ["the base copy of an edited file", '"the edited title at the base" passes', false],
  ])("scores a met line against the head: %s", async (_name, evidence, ok) => {
    expect(await score(await at(headHost()), evidence)).toBe(ok);
  });

  it("gives a file the id git gives it", () => {
    expect(gitBlobId(Buffer.from("hello\n"))).toBe("ce013625030ba8dba906f756967f9e9ca394464a");
  });

  it.each([
    ["no title is cited", "`src/new.ts` holds the change", 0],
    ["a title sits beside a path", '"a title nobody holds" beside `src/new.ts`', 0],
    ["the title is in a file the checkout holds", '"a title the base and head share" passes', 0],
    ["the title is in a file that differs", '"a title only the head carries" passes', 1],
    ["no head file holds the title", '"a title nobody holds" passes', 1],
  ])("requests no more than it needs when %s", async (_name, evidence, archives) => {
    const host = headHost();
    const world = await at(host);
    expect(host.calls).toHaveLength(2);
    await score(world, evidence);
    expect({ all: host.calls.length, archives: host.archives() }).toEqual({ all: 2 + archives, archives });
  });

  const many = (n: number, opts: HeadOpts = {}) => {
    const tree = Array.from({ length: n }, (_, i) => `src/t${i}.test.ts`);
    return headHost({ tree: [...tree, "package.json"], contents: Object.fromEntries(tree.map((path, i) => [path, titled(`a numbered title ${i} end`)])), ...opts });
  };

  // GitLab #4026: the cost of a title, held or not, is the same number of requests at any number of differing files.
  it.each([5, 400])("answers a title no file holds, and the last file's title, in three requests with %i differing test files", async (n) => {
    for (const [evidence, ok] of [['"a title nobody holds" passes', false], [`"a numbered title ${n - 1} end" passes`, true]] as const) {
      const host = many(n);
      expect(await score(await at(host), evidence)).toBe(ok);
      expect(host.calls).toHaveLength(3);
    }
  });

  it.each([["held first", ['"a numbered title 1 end"', '"a title nobody holds"']], ["unheld first", ['"a title nobody holds"', '"a numbered title 1 end"']]])("reads the archive once for several titled lines of one run, %s", async (_name, titles) => {
    const host = many(3);
    const world = await at(host);
    for (const title of titles) expect(await score(world, `${title} passes`)).toBe(title.includes("numbered"));
    expect(host.archives()).toBe(1);
  });

  const file = (title: string) => tarEntry("widgets-abc/src/new.test.ts", titled(title));
  it.each<[string, Buffer]>([
    ["is not gzip", Buffer.from("<html>")],
    ["stops before its end marker", gzipSync(file("a title only the head carries"))],
    ["states an entry longer than the archive", gzipSync(file("a title only the head carries").subarray(0, 520))],
    ["states a size that is not octal", gzipSync(Buffer.alloc(1024, "z"))],
    ["unpacks to more than 512 MiB", Buffer.concat(Array<Buffer>(513).fill(gzipSync(Buffer.alloc(1024 * 1024))))],
  ])("refuses an archive that %s", async (_name, archive) => {
    await expect(score(await at(headHost({ archive })), '"a title only the head carries" passes')).rejects.toThrow("not a readable gzipped tar");
  });

  it("takes no title from an entry whose bytes are not a head test file's, whatever its name", async () => {
    const host = headHost({ archive: tarGz({ "src/new.test.ts": titled("a title slipped into the archive") }) });
    await expect(score(await at(host), '"a title slipped into the archive" passes')).rejects.toThrow("is not shown to lack it");
  });

  it("accepts a title it finds while another file is missing from the archive, and gives no verdict on one it does not", async () => {
    const archive = tarGz({ "src/new.test.ts": titled("a title only the head carries") });
    expect(await score(await at(headHost({ archive })), '"a title only the head carries" passes')).toBe(true);
    await expect(score(await at(headHost({ archive })), '"a title nobody holds" passes')).rejects.toThrow("is not shown to lack it");
  });

  it("asks the archive for no symlink's content", async () => {
    expect(await score(await at(headHost({ symlink: "src/moved-on.test.ts" })), '"a title nobody holds" passes')).toBe(false);
  });

  it("stops reading a body at the number of bytes it is given", async () => {
    const chunk = new Uint8Array(1000);
    let pulled = 0;
    const long = () => new Response(new ReadableStream({ pull: (c) => { if (++pulled > 100) c.close(); else c.enqueue(chunk); } }));
    vi.stubGlobal("fetch", async () => long());
    try {
      await expect(httpGet("https://api.github.com/x", {}, 5000)).rejects.toThrow("over 5000 bytes");
      expect(pulled).toBeLessThanOrEqual(8);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it.each<[string, number | undefined]>([["over 1 MB", 1024 * 1024 + 1], ["of no stated size", undefined]])("refuses a differing test file %s before requesting it", async (_name, bytes) => {
    const host = headHost({ size: { path: "src/new.test.ts", bytes } });
    await expect(at(host)).rejects.toThrow("src/new.test.ts at");
    expect(host.archives()).toBe(0);
  });

  it("reads a differing test file of exactly 1 MB", async () => {
    const big = titled("a title only the head carries").padEnd(1024 * 1024, " ");
    const host = headHost({ size: { path: "src/new.test.ts", bytes: big.length }, contents: { "src/new.test.ts": big } });
    expect(await score(await at(host), '"a title only the head carries" passes')).toBe(true);
  });

  it.each<[string, HeadOpts, string]>([
    ["a truncated tree", { truncated: true }, "truncated"],
    ["a test file the tree names no blob id for", { noBlobId: "src/kept.test.ts" }, "no blob id for src/kept.test.ts"],
  ])("refuses %s rather than checking evidence against part of the head", async (_name, opts, message) => {
    const run = async () => score(await at(headHost(opts)), '"a title only the head carries" passes');
    await expect(run()).rejects.toThrow(message);
  });
});

describe("test titles are read in one pass per line (GitLab #3963)", () => {
  /** The pattern testTitles really uses, taken from its call. */
  function titlePattern(): RegExp {
    const spy = vi.spyOn(String.prototype, "matchAll");
    testTitles("");
    const pattern = spy.mock.calls[0]![0] as RegExp;
    spy.mockRestore();
    return pattern;
  }

  it.each([["line feed", "\n"], ["carriage return", "\r"], ["line separator", "\u2028"], ["paragraph separator", "\u2029"]])("starts a match on the declaration's own line after a run of %s", (_name, end) => {
    const pattern = titlePattern();
    const blank = end.repeat(1000);
    const found = [...`${blank}  it("a long enough title", () => {});`.matchAll(pattern)];
    expect(found.map((m) => [m.index, m[1]])).toEqual([[blank.length, "a long enough title"]]);
  });
});

describe("the public log carries no GitLab issue text (GitLab #2724)", () => {
  it("prints numbers and verdicts, never a criterion or a note, in both directions", async () => {
    const canary = "CANARY-criterion-text";
    const issues = { 5: { description: CRITERIA(2, canary), notes: ["NOTE-CANARY prose"] }, 9: { description: "x", labels: [] } };
    const failing = await gate(issues, [{ number: 3, body: `${met(5, 1)}\nfollow-up: GitLab#9\n` }], 3);
    const full = formatAcceptance(failing.report);
    expect(full).toContain(canary);
    const pub = formatPublicAcceptance(failing.report, "rerun");
    expect(pub).not.toContain("CANARY");
    expect(pub).toContain("✗ GitLab#5: 1/2 criteria dispositioned");
    expect(pub).toContain("5.2 [UNMAPPED]");
    expect(pub).toContain("✗ follow-up GitLab#9: exists pass, open pass, cross-linked not-assessed, priority fail");
    expect(pub).toContain("✗ acceptance conservation FAILED.");
    const passing = await gate(issues, [{ number: 3, body: `${met(5, 1)}\n${met(5, 2)}\n` }], 3);
    expect(formatPublicAcceptance(passing.report, "rerun")).toContain("✓ every acceptance criterion");
  });
});

// GitLab #3884: which GitHub answers are read again, and where the reading stops.
describe("a GitHub read that fails in passing", () => {
  const PULL = JSON.stringify({ number: 3, body: "", head: { sha: HEAD }, merged_at: null });
  /** Reads pull request 3 through `get`, counting the requests and the waits. */
  async function read(get: () => Promise<{ status: number; text: string; retryAfter?: string }>, totalSeconds = 300) {
    let requests = 0;
    const slept: number[] = [];
    const github = gitHubPulls(async () => { requests++; return get(); }, GH, REPO, undefined, { budget: { totalSeconds, spentSeconds: 0 }, sleep: async (s) => { slept.push(s); }, onRetry: () => undefined });
    const thrown = await github.pullRequest(3).then(() => undefined, (e: unknown) => e);
    return { requests, slept, thrown };
  }
  const answers = (status: number, extra = {}) => async () => ({ status, text: "CANARY-body", ...extra });
  const throws = (error: Error) => async () => { throw error; };

  it("ends after eight requests with a GitHubReadError naming the path, when every answer is a 502", async () => {
    const r = await read(answers(502));
    expect({ requests: r.requests, slept: r.slept }).toEqual({ requests: 8, slept: [1, 2, 4, 8, 16, 32, 64] });
    expect(r.thrown).toBeInstanceOf(GitHubReadError);
    expect(String(r.thrown)).toContain("GitHub stayed unavailable: 8 attempts (7 retries, 127 s of waiting), the last answer HTTP 502; GET /pulls/3 on GitHub and everything after it was not fetched");
    expect(String(r.thrown)).not.toContain("CANARY");
  });

  it("waits as long as an all-digit Retry-After asks, and stops at the run's budget", async () => {
    const r = await read(answers(503, { retryAfter: "20" }), 30);
    expect({ requests: r.requests, slept: r.slept }).toEqual({ requests: 2, slept: [20] });
    expect(String(r.thrown)).toContain("would pass this run's 30 s retry budget");
    expect((await read(answers(503, { retryAfter: "20 CANARY" }), 3)).slept).toEqual([1, 2]);
  });

  it("retries a request that timed out", async () => {
    const r = await read(throws(new DOMException("The operation was aborted due to timeout", "TimeoutError")), 3);
    expect(r.slept).toEqual([1, 2]);
    expect(String(r.thrown)).toContain("GitHub answered nothing (timeout)");
  });

  it.each([
    ["HTTP 500", answers(500)],
    ["HTTP 403", answers(403, { retryAfter: "1" })],
    ["HTTP 404", answers(404)],
    ["HTTP 429", answers(429, { retryAfter: "1" })],
    ["a refused connection", throws(Object.assign(new TypeError("fetch failed"), { cause: { code: "ECONNREFUSED" } }))],
    ["a DNS failure", throws(Object.assign(new TypeError("fetch failed"), { cause: { code: "ENOTFOUND" } }))],
    ["a 200 that is not JSON", answers(200)],
    ["a pull request", async () => ({ status: 200, text: PULL })],
  ])("asks once for %s", async (_name, get) => {
    const r = await read(get);
    expect({ requests: r.requests, slept: r.slept }).toEqual({ requests: 1, slept: [] });
    expect(String(r.thrown)).not.toMatch(/CANARY|retry-after/);
  });
});
