import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import { cleanCiEnv } from "./cli/ci-context-test-support.js";
import { automaticMergeDifference, storedObjectsGit } from "./client-git.js";
import { readNamesSafe } from "./fs-walk.js";
import { policyMergeBinding } from "./review-policy-merge.js";
import { importClosure, SPAWN_POLICY, type Git } from "./review-scope.js";
import { postGate, type CommentsApi, type PrComment } from "./review-verdicts.js";
import { sourceFingerprint } from "./spawn-policy-fingerprint.js";

// GitLab #3495: a verdict is carried across a merge of main whose only hand-resolved file is the spawn policy, and across
// nothing else. Each head is a real commit in a repository built here; the rows that decide a merge run the gate itself.
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path: string): string => readFileSync(join(ROOT, path), "utf8");
const ENTRY = "src/cli/review-scope.ts";
const closureOf = (entry: string): string[] => importClosure(entry, (path) => (existsSync(join(ROOT, path)) ? read(path) : undefined));

type Files = Record<string, string>;
type Row = Record<string, unknown> & { provenance?: { reviewer: string; evidence: string; inputs: unknown[] } };
type Policy = { schemaVersion: number; sourceRoot: string; entries: Row[]; templates: Row[] };

const A = "src/zz-a.ts#run:spawnSync:1";
const B = "src/zz-b.ts#run:spawnSync:1";
const C = "src/zz-c.ts#run:spawnSync:1";
/** The spawn policy of a tree that holds `files`: every fingerprint is the guard's, `evidence` is each row's text. */
function policyOf(files: Files, evidence: Record<string, string>): Policy {
  const print = (path: string): string => sourceFingerprint(path, files[path]!);
  const entry = (callKey: string, path: string, inputs: string[]): Row => ({
    path, symbol: "run", primitive: "spawnSync", callKey, argvSource: `the fixed argv of ${path}`, disposition: "no-target-secret", reason: `only fixed words reach the child of ${path}`,
    provenance: { reviewer: "fixture", evidence: evidence[callKey]!, inputs: inputs.map((input) => ({ path: input, sourceSha256: print(input) })) },
    falsifier: `pass a value to the child of ${path}`, reviewedSourceSha256: print(path), fingerprintVersion: 2,
  });
  return {
    schemaVersion: 1, sourceRoot: "src",
    entries: [entry(A, "src/zz-a.ts", ["src/zz-shared.ts"]), entry(B, "src/zz-b.ts", ["src/zz-shared.ts"]), entry(C, "src/zz-c.ts", [])],
    templates: [{ templateKey: "src/zz-c.ts#template:T", path: "src/zz-c.ts", symbol: "T", templateSha256: "a".repeat(64), callKeys: [], consumer: { path: "src/zz-a.ts", symbol: "run", sourceSha256: print("src/zz-a.ts") }, fingerprintVersion: 2 }],
  };
}
const text = (policy: Policy): string => `${JSON.stringify(policy, null, 2)}\n`;
const edited = (policy: Policy, change: (policy: Policy) => void): string => {
  const copy = structuredClone(policy);
  change(copy);
  return text(copy);
};

const repo = mkdtempSync(join(tmpdir(), "policy-merge-repo-"));
const scratch = mkdtempSync(join(tmpdir(), "policy-merge-"));
afterAll(() => {
  rmSync(repo, { recursive: true, force: true });
  rmSync(scratch, { recursive: true, force: true });
});
afterEach(() => vi.unstubAllEnvs());

const gitEnv = { PATH: process.env.PATH ?? "", HOME: scratch, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", LC_ALL: "C" };
const tryGit = (...args: string[]) => spawnSync("git", ["-C", repo, "-c", "user.name=Policy fixture", "-c", "user.email=policy@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0", "-c", "maintenance.auto=false", ...args], { encoding: "utf8", env: gitEnv });
const git = (...args: string[]): string => {
  const run = tryGit(...args);
  if (run.status !== 0) throw new Error(`git ${args.join(" ")}: ${run.stderr}`);
  return run.stdout.trim();
};
const write = (files: Files): void => {
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), content);
  }
};
const commitAll = (message: string): string => {
  git("add", "-A");
  git("commit", "-q", "--allow-empty", "-m", message);
  return git("rev-parse", "HEAD");
};
const commitOn = (parent: string, files: Files, message = "change"): string => {
  git("checkout", "-q", "--detach", parent);
  write(files);
  return commitAll(message);
};
/** `git merge theirs` on `ours`, with `files` written over what git left before the commit: how a conflict is resolved by hand. */
const mergeOn = (ours: string, theirs: string, files: Files, message = "Merge main into the branch"): string => {
  git("checkout", "-q", "--detach", ours);
  tryGit("merge", "-q", "--no-ff", "--no-commit", theirs);
  write(files);
  return commitAll(message);
};

// main0: every row stamped. The branch changes zz-a.ts, so it re-stamps rows A and T and adds to A's evidence; main then
// changes zz-shared.ts twice, so it re-stamps A and B beside the branch's lines each time and adds to A's evidence too.
const plain = (first = "one", last = "nine"): string => [first, "two", "three", "four", "five", "six", "seven", "eight", last].map((word) => `export const ${word} = 1;\n`).join("");
const files0: Files = { "src/zz-a.ts": "export const a = 0;\n", "src/zz-b.ts": "export const b = 0;\n", "src/zz-c.ts": "export const c = 0;\n", "src/zz-shared.ts": "export const s = 0;\n" };
const evidence0 = { [A]: "Read A.", [B]: "Read B.", [C]: "Read C." };
const branchFiles = { "src/zz-a.ts": "export const a = 100;\n" };
const BRANCH_TEXT = " Branch: A takes one more fixed word.";
const files1 = { ...files0, "src/zz-shared.ts": "export const s = 1;\n" };
const evidence1 = { ...evidence0, [A]: `${evidence0[A]!} Main 1: shared grew.` };
const files2 = { ...files0, "src/zz-shared.ts": "export const s = 2;\n" };
const evidence2 = { ...evidence1, [A]: `${evidence1[A]!} Main 2: shared grew again.`, [C]: "Read C. Main 2 read it again." };

git("init", "-q", "-b", "main");
const support = ["CLAUDE.md", "tsconfig.json", "package.json", "src/cli/sync-stdio.ts", "src/launch-diagnostics.ts", "src/secret-redact.ts", "src/secret-argv.ts", "src/symlinked-modules-guard.ts", ...closureOf(ENTRY), ...closureOf("src/cli/test-deps.ts"), ...readNamesSafe(join(ROOT, "report-template")).filter((name) => name.endsWith(".mjs")).map((name) => `report-template/${name}`)];
write(Object.fromEntries(support.map((path) => [path, read(path)])));
write({ ...files0, "src/zz-plain.ts": plain(), "src/zz-clash.ts": "export const clash = 0;\n", [SPAWN_POLICY]: text(policyOf(files0, evidence0)) });
const main0 = commitAll("main 0");
// A side branch that main later merges: its commit is an ancestor of main that main itself never pointed at.
const side = commitOn(main0, { "src/zz-side.ts": "export const side = 1;\n" }, "side work");
const main1 = commitOn(main0, { ...files1, "src/zz-plain.ts": plain("first"), [SPAWN_POLICY]: text(policyOf(files1, evidence1)) }, "main 1");
const main2 = commitOn(main1, { ...files2, [SPAWN_POLICY]: text(policyOf(files2, evidence2)) }, "main 2");
const mainTip = mergeOn(main2, side, {}, "Merge the side branch");
git("branch", "-f", "main", mainTip);
// GitLab #2614: an MR's base must be in the history of the checkout the gate runs from, so the gate here is the
// fixture's own copy of the tool, started from a checkout of the fixture's main (moved to the main each row names).
const mainCheckout = join(scratch, "main-checkout");
git("worktree", "add", "-q", "--detach", mainCheckout, mainTip);
symlinkSync(join(ROOT, "node_modules"), join(mainCheckout, "node_modules"));

const branchPolicy = policyOf({ ...files0, ...branchFiles }, { ...evidence0, [A]: `${evidence0[A]!}${BRANCH_TEXT}` });
// `.gitlab-ci.yml` makes the operator's sign-off required beside the three reviews of a High change.
const branchWork = { ...branchFiles, "src/zz-plain.ts": plain("one", "ninth"), ".gitlab-ci.yml": "# fixture\n" };
const reviewed = commitOn(main0, { ...branchWork, [SPAWN_POLICY]: text(branchPolicy) }, "the reviewed work");

// The resolution the runbook prescribes, written out by this test: main's file, the branch's two rows re-derived.
const resolved1 = policyOf({ ...files1, ...branchFiles }, { ...evidence1, [A]: `${evidence1[A]!}${BRANCH_TEXT}` });
const resolved2 = policyOf({ ...files2, ...branchFiles }, { ...evidence2, [A]: `${evidence2[A]!}${BRANCH_TEXT}` });
const merged1 = mergeOn(reviewed, main1, { [SPAWN_POLICY]: text(resolved1) });
const merged2 = mergeOn(merged1, main2, { [SPAWN_POLICY]: text(resolved2) });

const PASSES = ["defect", "security", "acceptance", "operator"];
const verdict = (pass: string, sha: string, says = "clean"): string => {
  const file = join(scratch, `${pass}-${sha.slice(0, 12)}-${says}.json`);
  writeFileSync(file, JSON.stringify({ pass, reviewed_head_sha: sha, verdict: says }));
  return file;
};
type Gate = { missing: string[]; blocking: string[]; ok: boolean; reviews: { pass: string; reviewed_head_sha: string; binding: string; detail: string; carried?: unknown }[] };
/** `review-scope.ts gate` at `head` with these verdict files: its exit status and the JSON it printed. `mainSha` null omits --main-sha. */
const gate = (head: string, verdicts: string[], mainSha: string | null = mainTip): { status: number | null; json: Gate } => {
  git("checkout", "-q", "--detach", head);
  git("-C", mainCheckout, "checkout", "-q", "--detach", mainSha ?? mainTip);
  const run = spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(mainCheckout, ENTRY), "gate", "--repo", repo, "--head", head, "--main", "main", "--closes", "1", ...(mainSha === null ? [] : ["--main-sha", mainSha]), ...verdicts.flatMap((file) => ["--verdict", file])], { cwd: mainCheckout, input: "", encoding: "utf8", env: cleanCiEnv() });
  if (run.stdout === "") throw new Error(`the gate printed nothing: ${run.stderr}`);
  return { status: run.status, json: JSON.parse(run.stdout) as Gate };
};
const all = (sha: string): string[] => PASSES.map((pass) => verdict(pass, sha));
const crossed = (merge: string, main: string) => ({ merge, main });

describe("the gate carries verdicts across a merge of main that only re-derives the spawn policy (GitLab #3495)", () => {
  it("accepts every verdict, the operator's among them, and names each one, its head and the merge; post-gate names them too", () => {
    expect(tryGit("merge-tree", "--write-tree", "--no-messages", "--name-only", reviewed, main1).stdout.split("\n").slice(1).filter(Boolean), "the policy is what git left to resolve by hand").toEqual([SPAWN_POLICY]);
    const { status, json } = gate(merged1, all(reviewed));
    const carried = { from: reviewed, merges: [crossed(merged1, main1)] };
    expect(json.reviews.map(({ pass, reviewed_head_sha, binding, carried }) => ({ pass, reviewed_head_sha, binding, carried }))).toEqual(PASSES.map((pass) => ({ pass, reviewed_head_sha: reviewed, binding: "policy-merge", carried })));
    expect(json.reviews[0]!.detail).toContain("did not see the commits of main merged there");
    expect({ status, missing: json.missing, blocking: json.blocking, ok: json.ok }).toEqual({ status: 0, missing: [], blocking: [], ok: true });

    const comments: PrComment[] = [];
    const api: CommentsApi = { list: () => comments, post: (_repo, _pr, body) => void comments.push({ body, authorAssociation: "OWNER", login: "fixture", edited: false }) };
    postGate(api, { owner: "zz", name: "zz" }, 1, json, []);
    const posted = JSON.parse(comments[0]!.body.split("\n").slice(3, -1).join("\n")) as { reviews: unknown[] };
    expect(posted.reviews).toEqual(PASSES.map((pass) => ({ review_kind: pass, reviewed_head_sha: reviewed, binding: "policy-merge", verdict: "clean", carried })));
  });

  // Several verdicts in one run, naming different heads, in both orders: what one head's verdict crossed is not another's.
  it.each([["oldest first", false], ["newest first", true]])("crosses two merges, and binds verdicts on three heads each by its own path, %s", (_label, reverse) => {
    const files = [verdict("defect", reviewed), verdict("security", merged1), verdict("acceptance", merged2), verdict("operator", reviewed)];
    const { status, json } = gate(merged2, reverse ? files.reverse() : files);
    const byPass = Object.fromEntries(json.reviews.map(({ pass, binding, carried }) => [pass, { binding, carried }]));
    const both = { binding: "policy-merge", carried: { from: reviewed, merges: [crossed(merged1, main1), crossed(merged2, main2)] } };
    expect(byPass).toEqual({ defect: both, operator: both, security: { binding: "policy-merge", carried: { from: merged1, merges: [crossed(merged2, main2)] } }, acceptance: { binding: "exact" } });
    expect({ status, ok: json.ok }).toEqual({ status: 0, ok: true });
  });

  it("still blocks on a carried block verdict: every review is bound, and the gate exits 1 naming it", () => {
    const { status, json } = gate(merged1, [verdict("defect", reviewed), verdict("security", reviewed, "block"), verdict("acceptance", reviewed), verdict("operator", reviewed)]);
    expect({ status, missing: json.missing, blocking: json.blocking, ok: json.ok }).toEqual({ status: 1, missing: [], blocking: ["security"], ok: false });
  });

  // Each head below is one step from the accepted one. Every verdict is void, the operator's with the rest.
  const at = (policy: string, extra: Files = {}, message?: string) => mergeOn(reviewed, main1, { [SPAWN_POLICY]: policy, ...extra }, message);
  const refused: [string, () => { from?: string; head: string; main?: string }, string][] = [
    ["a second file resolved by hand", () => {
      const from = commitOn(reviewed, { "src/zz-clash.ts": "export const clash = 1;\n" });
      const main = commitOn(main1, { "src/zz-clash.ts": "export const clash = 2;\n" });
      return { from, main, head: mergeOn(from, main, { [SPAWN_POLICY]: text(resolved1), "src/zz-clash.ts": "export const clash = 3;\n" }) };
    }, 'resolved a second file by hand: "src/zz-clash.ts"'],
    ["an extra change to a file git merged by itself", () => ({ head: at(text(resolved1), { "src/zz-plain.ts": `${plain("first", "ninth")}export const extra = 1;\n` }) }), `holds a change that is not git's own merge of its parents: "src/zz-plain.ts"`],
    ["a file the merge commit adds", () => ({ head: at(text(resolved1), { "src/zz-new.ts": "export const extra = 1;\n" }) }), `holds a change that is not git's own merge of its parents: "src/zz-new.ts"`],
    ["a policy row added", () => ({ head: at(edited(resolved1, (p) => p.entries.push({ ...p.entries[2]!, callKey: "src/zz-c.ts#extra:spawnSync:1" }))) }), 'added the policy row(s) "src/zz-c.ts#extra:spawnSync:1"'],
    ["a policy row removed", () => ({ head: at(edited(resolved1, (p) => p.entries.splice(2, 1))) }), `removed the policy row(s) ${JSON.stringify(C)}`],
    ["policy rows reordered", () => ({ head: at(edited(resolved1, (p) => p.entries.reverse())) }), 'reordered the policy rows under "entries"'],
    ["main's evidence dropped from a row the branch owns", () => ({ head: at(edited(resolved1, (p) => { p.entries[0]!.provenance!.evidence = `${evidence0[A]!}${BRANCH_TEXT}`; })) }), `changed the text of the policy row ${A} (provenance), which is not main's text with the branch's reviewed change`],
    ["evidence changed in a row the branch does not own", () => ({ head: at(edited(resolved1, (p) => { p.entries[1]!.provenance!.evidence += " And more."; })) }), `changed the text of the policy row ${B} (provenance), which is not main's, in a row the branch did not own`],
    ["a fingerprint changed on a row the branch does not own", () => ({ head: at(edited(resolved1, (p) => { p.entries[2]!.reviewedSourceSha256 = "b".repeat(64); })) }), `changed a fingerprint of the policy row ${C}, which the branch did not own`],
    ["a merge whose other parent is not on main", () => ({ head: mergeOn(reviewed, commitOn(main1, { "src/zz-stray.ts": "export const stray = 1;\n" }), { [SPAWN_POLICY]: text(resolved1) }) }), "is not a commit of main (it is not on the first-parent history of"],
    ["a rebase that is not identical", () => ({ head: commitOn(main1, { ...branchWork, "src/zz-plain.ts": plain("first", "ninth"), [SPAWN_POLICY]: text(resolved1) }, "the reviewed work") }), "the rebase changed, added or dropped a commit"],
    ["parents with two merge bases", () => {
      const early = commitOn(main0, { "src/zz-early.ts": "export const early = 1;\n" }, "early branch work");
      const main = mergeOn(main1, early, {}, "Merge the early work");
      const from = commitOn(mergeOn(early, main1, {}), { ...branchWork, "src/zz-plain.ts": plain("first", "ninth"), [SPAWN_POLICY]: text(resolved1) });
      return { from, main, head: mergeOn(from, main, {}) };
    }, "have 2 merge bases, not one"],
    ["a policy the branch changed outside its rows, dropped in the merge", () => {
      const from = commitOn(reviewed, { [SPAWN_POLICY]: text({ ...branchPolicy, schemaVersion: 2 }) });
      return { from, head: mergeOn(from, main1, { [SPAWN_POLICY]: text(resolved1) }) };
    }, "the branch changed the policy outside its rows"],
    ["two policy rows under one key", () => ({ head: at(edited(resolved1, (p) => p.entries.push(p.entries[2]!))) }), 'holds two rows with one key under "entries"'],
    ["a row of the branch stamped with another fingerprint version", () => {
      const older = (policy: Policy): string => edited(policy, (p) => { p.entries[0]!.fingerprintVersion = 1; });
      const from = commitOn(reviewed, { [SPAWN_POLICY]: older(branchPolicy) });
      return { from, head: mergeOn(from, main1, { [SPAWN_POLICY]: older(resolved1) }) };
    }, `the policy row ${A} is not stamped with fingerprint version 2`],
  ];
  it.each(refused)("voids every verdict on %s", (_label, build, reason) => {
    try {
      const { from = reviewed, head, main = mainTip } = build();
      git("branch", "-f", "main", main);
      const { status, json } = gate(head, all(from), main);
      expect(json.reviews.map(({ pass, binding, carried }) => ({ pass, binding, carried }))).toEqual(PASSES.map((pass) => ({ pass, binding: "stale", carried: undefined })));
      for (const { detail } of json.reviews) expect(detail).toContain(reason);
      expect({ status, missing: json.missing, ok: json.ok }).toEqual({ status: 1, missing: PASSES, ok: false });
    } finally {
      git("branch", "-f", "main", mainTip);
    }
  });

  it("carries nothing without --main-sha, and names the flag", () => {
    const { status, json } = gate(merged1, all(reviewed), null);
    expect(json.reviews.map(({ binding, carried }) => ({ binding, carried }))).toEqual(PASSES.map(() => ({ binding: "stale", carried: undefined })));
    for (const { detail } of json.reviews) expect(detail).toContain("run the gate again with --main-sha <main's tip, as GitHub reports it>");
    expect({ status, missing: json.missing, ok: json.ok }).toEqual({ status: 1, missing: PASSES, ok: false });
  });

  it("reads main from --main-sha, not from a ref the checkout under review can move", () => {
    const stray = commitOn(main1, { "src/zz-stray.ts": "export const stray = 2;\n" });
    const head = mergeOn(reviewed, stray, { [SPAWN_POLICY]: text(resolved1) });
    git("branch", "-f", "main", stray);
    try {
      const { json } = gate(head, all(reviewed));
      expect(json.reviews.map(({ binding }) => binding)).toEqual(PASSES.map(() => "stale"));
      expect(json.reviews[0]!.detail).toContain(`is not on the first-parent history of ${mainTip}`);
    } finally {
      git("branch", "-f", "main", mainTip);
    }
  });
});

// Each row changes what plain git answers in the checkout without changing a commit. The gate's answer is the commits'.
describe("the gate judges the stored commits, whatever else the checkout's repository holds (GitLab #3495)", () => {
  const PLAIN = "src/zz-plain.ts";
  // The merge base as it would read with main 1's edit already in it: git's merge then drops that edit.
  const otherTree = (): string => git("rev-parse", `${commitOn(main0, { [PLAIN]: plain("first") }, "another tree")}^{tree}`);
  const dropsMainsEdit = (): string => mergeOn(reviewed, main1, { [SPAWN_POLICY]: text(resolved1), [PLAIN]: plain("one", "ninth") });
  const plainGitDropsIt = (): void => expect(git("show", `${tryGit("merge-tree", "--write-tree", reviewed, main1).stdout.slice(0, 40)}:${PLAIN}`), "plain git answers from the planted state").toBe(plain("one", "ninth").trim());
  const graph = join(repo, ".git", "objects", "info", "commit-graph");
  const states: [string, () => string, () => void, () => void, string][] = [
    ["a commit-graph file that disagrees with the commits", dropsMainsEdit, () => {
      const tree = otherTree();
      git("commit-graph", "write", "--reachable");
      const bytes = readFileSync(graph);
      const chunk = (name: string): number => {
        const at = bytes.indexOf(name, 8, "latin1");
        return Number(bytes.readBigUInt64BE(at + 4));
      };
      const listed = bytes.subarray(chunk("OIDL"), chunk("CDAT"));
      const row = listed.indexOf(Buffer.from(main0, "hex")) / 20;
      Buffer.from(tree, "hex").copy(bytes, chunk("CDAT") + row * 36);
      rmSync(graph);
      writeFileSync(graph, bytes);
      plainGitDropsIt();
    }, () => rmSync(graph, { force: true }), `holds a change that is not git's own merge of its parents: "${PLAIN}"`],
    ["a replace ref", dropsMainsEdit, () => {
      git("replace", main0, git("commit-tree", otherTree(), "-m", "another merge base"));
      plainGitDropsIt();
    }, () => git("replace", "-d", main0), `holds a change that is not git's own merge of its parents: "${PLAIN}"`],
    ["a trailer setting", () => mergeOn(reviewed, main1, { [SPAWN_POLICY]: text(resolved1) }, "Merge main\n\nCensus-Ack: src/zz-a.ts#*"), () => {
      const shown = (): string => git("log", "-1", "--format=%(trailers:key=Census-Ack,valueonly)", "HEAD");
      expect(shown()).toBe("src/zz-a.ts#*");
      git("config", "trailer.separators", "=");
      expect(shown(), "plain git answers from the planted state").toBe("");
    }, () => git("config", "--unset", "trailer.separators"), "names Census-Ack"],
  ];
  it.each(states)("past %s", (_label, build, plant, remove, reason) => {
    const head = build();
    try {
      plant();
      const { status, json } = gate(head, all(reviewed));
      expect(json.reviews.map(({ binding }) => binding)).toEqual(PASSES.map(() => "stale"));
      for (const { detail } of json.reviews) expect(detail).toContain(reason);
      expect(status).toBe(1);
      expect(policyMergeBinding(reviewed, merged1, mainTip, repo, storedObjectsGit(repo)).binding, "the honest merge is still carried").toBe("policy-merge");
    } finally {
      remove();
    }
  });
});

describe("policyMergeBinding refuses every other shape (GitLab #3495)", () => {
  const bind = (head: string, from = reviewed, main = mainTip) => policyMergeBinding(from, head, main, repo, storedObjectsGit(repo));
  const at = (policy: string, message?: string): string => mergeOn(reviewed, main1, { [SPAWN_POLICY]: policy }, message);
  const raw = (tree: string, ...parents: string[]): string => git("commit-tree", `${tree}^{tree}`, ...parents.flatMap((parent) => ["-p", parent]), "-m", "raw");

  it("answers as the gate does, and leaves nothing in the repository or the temporary folder", () => {
    const before = [git("count-objects", "-v"), readNamesSafe(tmpdir()).filter((name) => name.startsWith("harvey-merge-")).length];
    expect(bind(merged2)).toMatchObject({ binding: "policy-merge", carried: { from: reviewed } });
    expect([git("count-objects", "-v"), readNamesSafe(tmpdir()).filter((name) => name.startsWith("harvey-merge-")).length]).toEqual(before);
  });

  const shapes: [string, () => { head: string; from?: string; main?: string }, string][] = [
    ["an ordinary commit after the merge", () => ({ head: commitOn(merged1, {}, "one more") }), "is not a merge of main: it has 1 parent(s), not two"],
    ["an ordinary commit before the merge", () => ({ head: mergeOn(commitOn(reviewed, {}, "one more"), main1, { [SPAWN_POLICY]: text(resolved1) }) }), "is not a merge of main: it has 1 parent(s), not two"],
    ["a merge of three parents", () => ({ head: raw(merged1, reviewed, main1, side) }), "it has 3 parent(s), not two"],
    ["a merge with main, itself a merge commit, as its first parent", () => ({ head: raw(merged1, mergeOn(main0, side, {}), reviewed) }), "not the previous head"],
    ["a commit of a branch main merged, which main never pointed at", () => ({ head: mergeOn(reviewed, side, {}) }), "is not a commit of main"],
    ["a commit of main newer than the main the gate was given", () => ({ head: merged1, main: main0 }), "is not a commit of main"],
    ["a merge of a commit of main the branch already held, which changes nothing", () => ({ from: merged2, head: raw(merged2, merged2, main1) }), `merges ${main1}, which the branch already held`],
    ["main's own policy taken whole", () => ({ head: at(text(policyOf(files1, evidence1))) }), `changed the text of the policy row ${A}`],
    ["a fingerprint of an owned row that is not the file's", () => ({ head: at(edited(resolved1, (p) => { p.entries[0]!.reviewedSourceSha256 = "b".repeat(64); })) }), `a fingerprint of the policy row ${A} is not the one the spawn guard computes`],
    ["a template row's fingerprint that is not the file's", () => ({ head: at(edited(resolved1, (p) => { (p.templates[0]!.consumer as Row).sourceSha256 = "b".repeat(64); })) }), "is not the one the spawn guard computes"],
    ["a field changed outside the rows", () => ({ head: at(text({ ...resolved1, schemaVersion: 2 })) }), "differs outside its rows"],
    ["a duplicate key the JSON reader drops", () => ({ head: at(text(resolved1).replace('"disposition": "no-target-secret"', '"disposition": "guarded",\n      "disposition": "no-target-secret"')) }), "in how the JSON is written"],
    ["a policy that is not JSON", () => ({ head: at("<<<<<<< HEAD\n") }), "is not a JSON object"],
    ["an executable policy file", () => {
      git("checkout", "-q", "--detach", merged1);
      chmodSync(join(repo, SPAWN_POLICY), 0o755);
      git("add", "-A");
      const tree = git("write-tree");
      git("reset", "-q", "--hard");
      return { head: git("commit-tree", tree, "-p", reviewed, "-p", main1, "-m", "raw") };
    }, "is not an ordinary file"],
    ["a merge message that acknowledges environment census rows", () => ({ head: at(text(resolved1), "Merge main\n\nCensus-Ack: src/zz-a.ts#*") }), "names Census-Ack"],
    ["a merge message that names the acknowledgement in other letters, outside its trailers", () => ({ head: at(text(resolved1), "Merge main\n\ncensus-ACK: src/zz-a.ts#*\n\nMore words.") }), "names Census-Ack"],
    ["a merge commit that declares a text encoding", () => ({ head: git("-c", "i18n.commitEncoding=ISO-8859-1", "commit-tree", `${merged1}^{tree}`, "-p", reviewed, "-p", main1, "-m", "raw") }), "declares a text encoding"],
    ["a policy whose rows are not a keyed list", () => ({ head: at(text({ ...resolved1, templates: [{ path: "src/zz-c.ts" }] })) }), 'has no list of keyed rows under "templates"'],
    ["a file a policy row names that the merge does not hold", () => {
      git("checkout", "-q", "--detach", reviewed);
      git("rm", "-q", "src/zz-b.ts");
      const from = commitAll("remove zz-b.ts");
      return { from, head: mergeOn(from, main1, { [SPAWN_POLICY]: text(resolved1) }) };
    }, '"src/zz-b.ts", which a policy row names, is not an ordinary file'],
    ["a main that is a ref, not a full sha", () => ({ head: merged1, main: "main" }), "main's tip was not given as a full sha"],
    ["a main the checkout does not hold", () => ({ head: merged1, main: "1".repeat(40) }), `git rev-list of ${"1".repeat(40)} failed`],
  ];
  it.each(shapes)("voids the verdict on %s", (_label, build, reason) => {
    const { from, head, main } = build();
    expect(bind(head, from, main)).toEqual({ binding: "stale", detail: expect.stringContaining(reason) });
  });

  // A command that fails is no answer, never an empty one: each row makes one of the proof's own reads fail or lie.
  const reads: [string, string, string | undefined, string][] = [
    ["the list of new commits", "rev-list --first-parent --parents", undefined, "git rev-list of the new commits failed"],
    ["the merge bases", "merge-base --all", undefined, "have 0 merge bases, not one"],
    ["the merge commit", "cat-file commit", undefined, "was not read"],
    ["the merge commit's own bytes", "cat-file commit", "tree 0\n\nMerge main\n", "do not hash to its id"],
    ["the policy's tree entry", "ls-tree -z", undefined, "is not an ordinary file at"],
    ["the policy's bytes", "cat-file --batch", undefined, "was not read"],
    ["the files main and the merge differ in", "diff --name-only", undefined, "git diff of main and the merge failed"],
  ];
  it.each(reads)("voids the verdict when git does not give %s", (_label, command, answer, reason) => {
    const stored = storedObjectsGit(repo);
    const failing: Git = (args, read) => (args.join(" ").startsWith(command) ? answer : stored(args, read));
    expect(policyMergeBinding(reviewed, merged1, mainTip, repo, failing)).toEqual({ binding: "stale", detail: expect.stringContaining(reason) });
  });

  it("gives no answer for a recomputed merge it cannot name or compare", () => {
    expect(automaticMergeDifference(repo, "main", main1, merged1)).toBe("a commit of the merge is not named by a full sha");
    expect(automaticMergeDifference(repo, reviewed, main1, "1".repeat(40))).toContain("git diff failed");
  });

  // What the branch itself did to the policy decides whether main's file with its rows re-stamped says the same thing.
  const branches: [string, (policy: Policy) => void, (policy: Policy) => void, (policy: Policy) => void, string][] = [
    ["the branch added a row", (p) => p.entries.push({ ...p.entries[2]!, callKey: "new" }), () => {}, (p) => p.entries.push({ ...p.entries[2]!, callKey: "new" }), "the branch itself added, removed or reordered a policy row"],
    ["the branch and main both rewrote one reason", (p) => { p.entries[0]!.reason = "branch"; }, (p) => { p.entries[0]!.reason = "main"; }, (p) => { p.entries[0]!.reason = "branch"; }, `the branch and main both changed reason of the policy row ${A}`],
    ["the branch rewrote evidence main extended", (p) => { p.entries[0]!.provenance!.evidence = "Rewritten."; }, () => {}, (p) => { p.entries[0]!.provenance!.evidence = "Rewritten."; }, `the branch and main both changed provenance.evidence of the policy row ${A}`],
    ["main removed a row the branch changed", () => {}, (p) => p.entries.splice(0, 1), (p) => p.entries.splice(0, 1), "main removed the policy row(s)"],
  ];
  it.each(branches)("voids the verdict when %s", (_label, branchEdit, mainEdit, resolution, reason) => {
    const from = commitOn(main0, { ...branchWork, [SPAWN_POLICY]: edited(branchPolicy, branchEdit) });
    const main = commitOn(main0, { ...files1, "src/zz-plain.ts": plain("first"), [SPAWN_POLICY]: edited(policyOf(files1, evidence1), mainEdit) });
    expect(bind(mergeOn(from, main, { [SPAWN_POLICY]: edited(resolved1, resolution) }), from, main)).toEqual({ binding: "stale", detail: expect.stringContaining(reason) });
  });

  it("voids the verdict when a row main added names a file the branch changed, which only a new stamp would answer", () => {
    const extra = (policy: Policy, files: Files): Policy => ({ ...policy, entries: [...policy.entries, { ...policy.entries[2]!, callKey: "main-row", provenance: { reviewer: "fixture", evidence: "Read.", inputs: [{ path: "src/zz-a.ts", sourceSha256: sourceFingerprint("src/zz-a.ts", files["src/zz-a.ts"]!) }] } }] });
    const main = commitOn(main0, { ...files1, [SPAWN_POLICY]: text(extra(policyOf(files1, evidence1), files1)) });
    const bound = (files: Files) => bind(mergeOn(reviewed, main, { [SPAWN_POLICY]: text(extra(resolved1, files)) }), reviewed, main);
    expect(bound(files1)).toEqual({ binding: "stale", detail: expect.stringContaining("a fingerprint of the policy row main-row is not the one the spawn guard computes") });
    expect(bound({ ...files1, ...branchFiles })).toEqual({ binding: "stale", detail: expect.stringContaining("changed a fingerprint of the policy row main-row, which the branch did not own") });
  });

  it("does not let the repository's configuration or attributes choose the merge it is compared with", () => {
    const from = commitOn(reviewed, { "src/zz-clash.ts": "export const clash = 1;\n" });
    const main = commitOn(main1, { "src/zz-clash.ts": "export const clash = 2;\n" });
    const head = mergeOn(from, main, { [SPAWN_POLICY]: text(resolved1), "src/zz-clash.ts": "export const clash = 1;\nexport const clash = 2;\n" });
    const attributes = join(repo, ".git", "info", "attributes");
    mkdirSync(dirname(attributes), { recursive: true });
    writeFileSync(attributes, "src/zz-clash.ts merge=union\n");
    try {
      expect(tryGit("merge-tree", "--write-tree", "--no-messages", "--name-only", from, main).stdout, "git in the repository itself reports no conflict there").not.toContain("src/zz-clash.ts");
      expect(bind(head, from, main)).toEqual({ binding: "stale", detail: expect.stringContaining('resolved a second file by hand: "src/zz-clash.ts"') });
    } finally {
      rmSync(attributes);
    }
  });

  it.each([
    ["has no `merge-tree --write-tree`, naming the version it needs", "merge-tree", "exit 129", "it needs git 2.38 or later"],
    ["answers merge-tree in another shape", "merge-tree", "printf 'unexpected\\0'; exit 0", "git merge-tree answered in an unexpected shape"],
    ["names no absolute object directory", "--git-path", "echo objects; exit 0", "the repository's object store was not found"],
  ])("voids the verdict under a git that %s", (_label, word, answer, reason) => {
    const real = spawnSync("/bin/sh", ["-c", "command -v git"], { encoding: "utf8", env: gitEnv }).stdout.trim();
    const bin = mkdtempSync(join(scratch, "git-"));
    writeFileSync(join(bin, "git"), `#!/bin/sh\nfor word in "$@"; do [ "$word" = ${word} ] && { ${answer}; }; done\nexec "${real}" "$@"\n`);
    chmodSync(join(bin, "git"), 0o755);
    vi.stubEnv("PATH", `${bin}${delimiter}${process.env.PATH ?? ""}`);
    expect(bind(merged1)).toEqual({ binding: "stale", detail: expect.stringContaining(reason) });
  });
});
