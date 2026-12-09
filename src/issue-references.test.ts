import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { parse as parseYaml } from "yaml";
import { gitLabReferencesOnGitHub } from "./acceptance-github-pr.js";
import { readEntriesSafe } from "./fs-walk.js";
import { buildResidualScopeInventory } from "./residual-scope.js";
// @ts-expect-error -- plain .mjs maintenance tool, no type declarations
import { issueMentions, unresolvableReferences } from "../tools/issue-reference-census.mjs";

// GitLab #1407 — WHAT A CLIENT READS MUST NAME AN ISSUE THAT EXISTS.
//
// Convention (the census tool, tools/issue-reference-census.mjs, measures it): GitLab iids and GitHub
// numbers overlap, so a reference in client-facing text names its host — `GitLab #N`, or
// `GitHub #N (archived)` for a GitHub issue with no GitLab counterpart. A bare `#N` in code comments is
// a GitHub number by the repository's rule for text written before the move (CLAUDE.md, "Hosting");
// new comments name the host too. Another repository's issue is written with that repository's name
// (`ATC GitLab #517`) and is out of this guard's scope.
//
// The guard resolves every Harvey reference against src/issue-reference-index.json, a snapshot of
// every GitLab iid and every GitHub number in the archived GitHub-to-GitLab map. A reference to an
// issue filed after the snapshot fails here: refresh the index with
// `node tools/issue-reference-census.mjs --write-index src/issue-reference-index.json`.

interface IssueMention { kind: "gitlab" | "github" | "other" | "bare" | "merge-request"; number?: number; raw: string }
interface IssueIndex { gitlabIssueIidRanges: [number, number][]; openGitlabIssueIids?: number[]; githubToGitlab: Record<string, number> }
const ROOT = new URL("..", import.meta.url);
const INDEX = JSON.parse(readFileSync(new URL("src/issue-reference-index.json", ROOT), "utf8")) as IssueIndex;
const HAS_REF = /#\d{2,5}\b/;

/** Every Harvey issue reference in `text` that a reader could not open: bare, or naming no issue. */
const unresolvable = (text: string, index: IssueIndex = INDEX): string[] => unresolvableReferences(text, index) as string[];

/**
 * Every issue reference inside a residual owner that does not name an issue someone still holds. An owner
 * is ownership, not provenance: each reference in it must resolve (GitHub numbers through the archived map)
 * to an OPEN GitLab issue. Bare, unmapped-GitHub and other-repository references are refused because their
 * state is not checkable here; a closed or archived issue belongs in the row's provenance instead.
 */
function closedIssueOwners(rows: readonly { id: string; owner?: string }[], index: IssueIndex = INDEX): string[] {
  if (!index.openGitlabIssueIids) return ["index has no openGitlabIssueIids: refresh it with --write-index"];
  const open = new Set(index.openGitlabIssueIids);
  return rows.flatMap((row) => (issueMentions(row.owner ?? "") as IssueMention[]).flatMap((mention) => {
    if (mention.kind === "merge-request") return [`${row.id}: owner "${row.owner}" names ${mention.raw}, a merge request, not an issue`];
    const iid = mention.kind === "gitlab" ? mention.number : mention.kind === "github" && mention.number !== undefined ? index.githubToGitlab[String(mention.number)] : undefined;
    if (iid === undefined) return [`${row.id}: ${mention.kind} reference ${mention.raw} in owner "${row.owner}" has no checkable GitLab state`];
    return open.has(iid) ? [] : [`${row.id}: owner "${row.owner}" names GitLab #${iid}, which is not open`];
  }));
}

function strings(value: unknown, at: string, out: { at: string; text: string }[] = []): { at: string; text: string }[] {
  if (typeof value === "string") out.push({ at, text: value });
  else if (Array.isArray(value)) value.forEach((item, i) => strings(item, `${at}/${i}`, out));
  else if (value && typeof value === "object") {
    // `sourceSnippet` and `taintTrace` (GitLab #1708) quote the AUDITED target's own source verbatim, comments
    // included, so a `#568` in them is the client's text and not a Harvey reference this guard governs.
    for (const [key, item] of Object.entries(value)) if (key !== "sourceSnippet" && key !== "taintTrace") strings(item, `${at}/${key}`, out);
  }
  return out;
}

const roots: string[] = [];
afterAll(() => { for (const root of roots) rmSync(root, { recursive: true, force: true }); });

describe("client-facing issue references resolve (GitLab #1407)", () => {
  it("resolves every reference in the assembled calibration deliverable", () => {
    const delivered = ["dry-run/findings.json", "dry-run/findings-report.json", "dry-run/scorecard.json", "dry-run/pii-data-map.json"]
      .flatMap((path) => strings(JSON.parse(readFileSync(new URL(path, ROOT), "utf8")), path));
    const referencing = delivered.filter(({ text }) => HAS_REF.test(text));
    expect(referencing.length, "the deliverable carries issue references, so this guard has a population").toBeGreaterThan(100);
    expect(referencing.flatMap(({ at, text }) => unresolvable(text).map((problem) => `${at}: ${problem}`))).toEqual([]);
  });

  it("resolves every reference in a Semgrep rule message, which becomes finding evidence in every engagement", () => {
    const dir = new URL("src/scan/rules/semgrep/", ROOT);
    const messages = readEntriesSafe(fileURLToPath(dir)).entries.map((entry) => entry.name).filter((name) => /\.ya?ml$/.test(name)).flatMap((name) => {
      const doc = parseYaml(readFileSync(new URL(name, dir), "utf8")) as { rules?: { id: string; message?: string }[] } | null;
      return (doc?.rules ?? []).map((rule) => ({ at: `${name}#${rule.id}`, text: rule.message ?? "" }));
    });
    expect(messages.filter(({ text }) => HAS_REF.test(text)).length).toBeGreaterThan(0);
    expect(messages.flatMap(({ at, text }) => unresolvable(text).map((problem) => `${at}: ${problem}`))).toEqual([]);
  });

  it("resolves every owner and next step a residual-scope row hands the client", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-issue-refs-")); roots.push(root);
    mkdirSync(join(root, "supabase/migrations"), { recursive: true }); mkdirSync(join(root, "service"));
    writeFileSync(join(root, "supabase/migrations/001.sql"), "create table public.t(id uuid);\n");
    writeFileSync(join(root, "service/app.py"), "import flask\napp = flask.Flask(__name__)\n");
    const inventory = buildResidualScopeInventory(root, { revision: "fixture", generatedAt: "2026-10-21T00:00:00.000Z", priorFindings: [
      { id: "CACHE-SCOPE-00", evidence: "2 read-through cache get/set pairs sit here. 1 cache write has no paired read." },
    ] });
    // GitLab #1346 delivered the column-drift row, whose owner was the third reference here.
    expect(strings(inventory, "residualScope").filter(({ text }) => HAS_REF.test(text)).length, "owners, provenance and next steps naming issues exist in this fixture").toBeGreaterThan(1);
    expect(strings(inventory, "residualScope").flatMap(({ at, text }) => unresolvable(text).map((problem) => `${at}: ${problem}`))).toEqual([]);
  });

  // GitLab #1312: an owner tells the client someone holds the work, so every issue it names must be open in
  // the index snapshot. A closed owner turns this red at the next index refresh; re-disposition the row
  // (new owner, or an engagement step) rather than pointing it at finished work.
  it("names only OPEN issues in every residual-scope owner", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-issue-owners-")); roots.push(root);
    mkdirSync(join(root, "supabase/migrations"), { recursive: true }); mkdirSync(join(root, "service"));
    writeFileSync(join(root, "supabase/migrations/001.sql"), "create table public.t(id uuid);\n");
    writeFileSync(join(root, "service/app.py"), "import flask\napp = flask.Flask(__name__)\n");
    const inventory = buildResidualScopeInventory(root, { revision: "fixture", generatedAt: "2026-10-30T00:00:00.000Z", priorFindings: [
      { id: "CACHE-SCOPE-00", evidence: "2 read-through cache get/set pairs sit here. 1 cache write has no paired read." },
    ] });
    const owners = inventory.rows.flatMap((row) => row.owner ? [row.owner] : []);
    // The only issue-named owner was GitLab #1346's column-drift row, which that issue delivered; the real
    // inventory now names none, so the synthetic list below carries both directions of this check.
    expect(owners.length, "python, cache, Vitals, drift and exclusion owners are all present").toBeGreaterThanOrEqual(5);
    expect(closedIssueOwners(inventory.rows)).toEqual([]);
    const index: IssueIndex = { gitlabIssueIidRanges: [[1, 1500]], openGitlabIssueIids: [1346], githubToGitlab: { "2205": 1346, "2206": 1347 } };
    expect(closedIssueOwners([
      { id: "open", owner: "GitLab #1346" },
      { id: "open-via-github", owner: "GitHub #2205" },
      { id: "plain", owner: "Engagement reviewer — SQL scope review" },
      { id: "closed", owner: "GitLab #1347" },
      { id: "closed-suffixed", owner: "GitLab #1347 (Vitals export)" },
      { id: "closed-in-text", owner: "Engagement reviewer (historical reference GitLab #1347)" },
      { id: "closed-via-github", owner: "GitHub #2206" },
      { id: "unmapped-github", owner: "GitHub #903 (archived)" },
      { id: "bare", owner: "#1346" },
    ], index).map((problem) => problem.split(":")[0])).toEqual(["closed", "closed-suffixed", "closed-in-text", "closed-via-github", "unmapped-github", "bare"]);
  });

  it("flags each shape a client must not read, and accepts each it may", () => {
    const index: IssueIndex = { gitlabIssueIidRanges: [[1, 1493]], githubToGitlab: { "2206": 1347 } };
    expect(unresolvable('owner: "#2206"', index)).toHaveLength(1);
    expect(unresolvable("owner GitLab #2206", index)).toEqual(["GitLab #2206 does not exist: …owner GitLab #2206"]);
    expect(unresolvable("GitHub #903 (archived)", index)).toHaveLength(1);
    expect(unresolvable("owner GitLab #1347 and GitHub #2206 (archived)", index)).toEqual([]);
    expect(unresolvable("the class of the ATC finding tracked as ATC GitLab #517", index)).toEqual([]);
  });

  // GitLab #1664: each spelling below once passed the guards because they only read `#NN`..`#NNNNN`.
  it.each([
    ["a single-digit number", "owner #7"],
    ["a merge request", "see !116"],
    ["a GitHub issue URL", "see https://github.com/jharvieux/Harvey/issues/2206"],
    ["a GitHub number without (archived)", "owner GitHub #2206"],
    ["a GitLab issue URL naming an issue GitLab never issued", "see https://gitlab.com/harvieux-enterprises-group/Harvey/-/issues/9999"],
    ["a work_items URL naming an issue GitLab never issued", "see https://gitlab.com/harvieux-enterprises-group/Harvey/-/work_items/9999"],
    ["`issue N` naming an issue GitLab never issued", "owner issue 9999"],
    ["a merge request URL", "see https://gitlab.com/harvieux-enterprises-group/Harvey/-/merge_requests/116"],
  ])("a client-facing guard refuses %s", (_form, text) => {
    const index: IssueIndex = { gitlabIssueIidRanges: [[1, 1493]], githubToGitlab: { "2206": 1347 } };
    expect(unresolvable(text, index)).toHaveLength(1);
  });

  it.each([
    ["GitLab #N", "GitLab #1347"],
    ["an issue URL", "https://gitlab.com/harvieux-enterprises-group/Harvey/-/issues/1347"],
    ["a work_items URL", "https://gitlab.com/harvieux-enterprises-group/Harvey/-/work_items/1347."],
    ["issue N", "tracked in issue 1347"],
    ["GitHub #N (archived)", "GitHub #2206 (archived)"],
  ])("a client-facing guard accepts %s when the issue exists", (_form, text) => {
    const index: IssueIndex = { gitlabIssueIidRanges: [[1, 1493]], githubToGitlab: { "2206": 1347 } };
    expect(unresolvable(text, index)).toEqual([]);
  });
});

// GitLab #2724: after the move to GitHub, a pull request body is read on GitHub, where a bare `#N` links GitHub's own
// issue or pull request N, and so does `GitLab #N` with a space (MEASURED 2026-12-09 through GitHub's Markdown API).
// There a GitLab issue is written `GitLab#N`, with no space: the acceptance gate reads it as the GitLab issue and
// refuses the other forms in a grammar line, and the client-facing resolver above reads the same spelling as GitLab.
describe("a GitLab issue in a GitHub pull request body is written GitLab#N (GitLab #2724)", () => {
  const index: IssueIndex = { gitlabIssueIidRanges: [[1, 1493]], githubToGitlab: {} };

  it("the resolver reads GitLab#N as a GitLab issue, the same as GitLab #N", () => {
    expect((issueMentions("refs GitLab#1347") as IssueMention[]).map((m) => [m.kind, m.number])).toEqual([["gitlab", 1347]]);
    expect(unresolvable("refs GitLab#1347", index)).toEqual([]);
    expect(unresolvable("refs GitLab#9999", index)).toHaveLength(1);
  });

  it.each([
    ["GitLab#N", "ACCEPTANCE GitLab#1347.1 met: `src/x.ts` holds", 0],
    ["a bare #N", "ACCEPTANCE #1347.1 met: `src/x.ts` holds", 1],
    ["GitLab #N with a space", "ACCEPTANCE GitLab #1347.1 met: `src/x.ts` holds", 1],
    ["a bare follow-up", "follow-up: #1347", 1],
    ["a closing keyword", "Closes #1347", 1],
  ])("the acceptance gate on a pull request body: %s", (_form, line, refused) => {
    expect(gitLabReferencesOnGitHub(line).problems).toHaveLength(refused);
  });
});

// GitLab #1664: the open-owner guard resolved only `#NN`..`#NNNNN`, so an owner spelled any other way
// passed while some other owner still named an open issue. Driven through the guard itself, not the
// residual-scope inventory, so no fixture count can stand in for the check.
describe("residual-scope owners are resolved in every spelling (GitLab #1664)", () => {
  const index: IssueIndex = { gitlabIssueIidRanges: [[1, 1500]], openGitlabIssueIids: [1346], githubToGitlab: { "2205": 1346, "2206": 1347 } };
  const GITLAB = "https://gitlab.com/harvieux-enterprises-group/Harvey/-";
  const forms: [string, (iid: number, github: number) => string][] = [
    ["GitLab #N", (iid) => `GitLab #${iid}`],
    ["GitHub #N", (_iid, github) => `GitHub #${github}`],
    ["GitHub #N (archived)", (_iid, github) => `GitHub #${github} (archived)`],
    ["an issue URL", (iid) => `${GITLAB}/issues/${iid}`],
    ["a work_items URL", (iid) => `${GITLAB}/work_items/${iid}`],
    ["a GitHub issue URL", (_iid, github) => `https://github.com/jharvieux/Harvey/issues/${github}`],
    ["issue N", (iid) => `issue ${iid}`],
    ["GitLab issue N", (iid) => `GitLab issue ${iid}`],
  ];
  it.each(forms)("%s: an open issue is accepted and a closed one is refused, beside a valid owner", (_form, spell) => {
    const owner = (iid: number, github: number) => `GitLab #1346 and ${spell(iid, github)}`;
    expect(closedIssueOwners([{ id: "open", owner: spell(1346, 2205) }, { id: "open-beside", owner: owner(1346, 2205) }], index)).toEqual([]);
    const closed = closedIssueOwners([{ id: "closed", owner: spell(1347, 2206) }, { id: "closed-beside", owner: owner(1347, 2206) }], index);
    expect(closed.map((problem) => problem.split(":")[0])).toEqual(["closed", "closed-beside"]);
    expect(closed.join("\n")).toContain("GitLab #1347, which is not open");
  });

  it.each([
    ["a merge request", "!114"],
    ["a merge request URL", `${GITLAB}/merge_requests/114`],
    ["a single-digit bare number", "#5"],
    ["a bare number of any length", "#1346"],
    ["another repository's issue URL", "https://gitlab.com/harvieux-enterprises-group/atc/-/issues/1346"],
    ["another repository's reference", "ATC GitLab #1346"],
    ["a GitHub number with no GitLab counterpart", "GitHub #903 (archived)"],
  ])("refuses %s, even beside a valid open owner", (_form, text) => {
    const problems = closedIssueOwners([{ id: "alone", owner: text }, { id: "beside", owner: `GitLab #1346 and ${text}` }], index);
    expect(problems.map((problem) => problem.split(":")[0])).toEqual(["alone", "beside"]);
  });
});
