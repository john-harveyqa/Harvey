import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { parse as parseYaml } from "yaml";
import { readEntriesSafe } from "./fs-walk.js";
import { buildResidualScopeInventory } from "./residual-scope.js";
// @ts-expect-error -- plain .mjs maintenance tool, no type declarations
import { referenceForm } from "../tools/issue-reference-census.mjs";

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

interface IssueIndex { gitlabIssueIidRanges: [number, number][]; githubToGitlab: Record<string, number> }
const ROOT = new URL("..", import.meta.url);
const INDEX = JSON.parse(readFileSync(new URL("src/issue-reference-index.json", ROOT), "utf8")) as IssueIndex;
const REF = /#(\d{2,5})\b/g;
const HAS_REF = /#\d{2,5}\b/;

/** Every Harvey issue reference in `text` that a reader could not open: bare, or naming no issue. */
function unresolvable(text: string, index: IssueIndex = INDEX): string[] {
  const out: string[] = [];
  for (const match of text.matchAll(REF)) {
    const number = Number(match[1]);
    const form = referenceForm(text, match.index) as "gitlab" | "github" | "other" | "bare";
    const context = text.slice(Math.max(0, match.index - 40), match.index + match[0].length);
    if (form === "other") continue;
    if (form === "bare") out.push(`bare (no host): …${context}`);
    else if (form === "gitlab" && !index.gitlabIssueIidRanges.some(([low, high]) => number >= low && number <= high)) out.push(`GitLab #${number} does not exist: …${context}`);
    else if (form === "github" && !(String(number) in index.githubToGitlab)) out.push(`GitHub #${number} is not an archived issue: …${context}`);
  }
  return out;
}

function strings(value: unknown, at: string, out: { at: string; text: string }[] = []): { at: string; text: string }[] {
  if (typeof value === "string") out.push({ at, text: value });
  else if (Array.isArray(value)) value.forEach((item, i) => strings(item, `${at}/${i}`, out));
  else if (value && typeof value === "object") for (const [key, item] of Object.entries(value)) strings(item, `${at}/${key}`, out);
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
    const owners = inventory.rows.flatMap((row) => row.owner ? [row.owner] : []);
    expect(owners.filter((owner) => /#\d/.test(owner)).length, "rows that name an owning issue exist in this fixture").toBeGreaterThan(1);
    expect(strings(inventory, "residualScope").flatMap(({ at, text }) => unresolvable(text).map((problem) => `${at}: ${problem}`))).toEqual([]);
  });

  it("flags each shape a client must not read, and accepts each it may", () => {
    const index: IssueIndex = { gitlabIssueIidRanges: [[1, 1493]], githubToGitlab: { "2206": 1347 } };
    expect(unresolvable('owner: "#2206"', index)).toHaveLength(1);
    expect(unresolvable("owner GitLab #2206", index)).toEqual(["GitLab #2206 does not exist: …owner GitLab #2206"]);
    expect(unresolvable("GitHub #903 (archived)", index)).toHaveLength(1);
    expect(unresolvable("owner GitLab #1347 and GitHub #2206 (archived)", index)).toEqual([]);
    expect(unresolvable("the class of the ATC finding tracked as ATC GitLab #517", index)).toEqual([]);
  });
});
