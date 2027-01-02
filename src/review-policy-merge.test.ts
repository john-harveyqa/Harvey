import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import { cleanCiEnv } from "./cli/ci-context-test-support.js";
import { automaticMergeDifference, storedObjectsGit } from "./client-git.js";
import { readNamesSafe } from "./fs-walk.js";
import { mergedPolicyErrors, policyMergeBinding } from "./review-policy-merge.js";
import { importClosure, type Git } from "./review-scope.js";
import { postGate, type CommentsApi, type PrComment } from "./review-verdicts.js";
import { SPAWN_POLICY, stampPath } from "./spawn-policy-store.js";
import { notesOf, policyFiles, stampsOf, type Files, type FixtureRow } from "./cli/spawn-policy-test-support.js";

// GitLab #3495, #3780: a verdict is carried across a merge of main whose only hand-resolved files are stamps of the spawn
// policy, each its merged source's, and across nothing else. Each head is a real commit in a repository built here; the rows that decide a merge run the gate itself.
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path: string): string => readFileSync(join(ROOT, path), "utf8");
const ENTRY = "src/cli/review-scope.ts";
const closureOf = (entry: string): string[] => importClosure(entry, (path) => (existsSync(join(ROOT, path)) ? read(path) : undefined));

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

// The branch adds a statement to zz-shared.ts just before the one main changes, twice. Git merges the source, whose
// statements stand apart, and leaves its stamp in conflict, where they are neighbours. Both sides add a note to one row.
const plain = (first = "one", last = "nine"): string => [first, "two", "three", "four", "five", "six", "seven", "eight", last].map((word) => `export const ${word} = 1;\n`).join("");
const SHARED = "src/zz-shared.ts";
const SHARED_STAMP = stampPath(SHARED);
const GAP = "//\n".repeat(8);
const shared = (two: number, extra = ""): string => `export const one = 1;\n${extra}${GAP}export const two = ${two};\n`;
const EXTRA = "export const extra = 1;\n";
const files0: Files = { "src/zz-a.ts": "export const a = 0;\n", "src/zz-b.ts": "export const b = 0;\n", "src/zz-c.ts": "export const c = 0;\n", [SHARED]: shared(0) };
const A_NOTES: FixtureRow["notes"] = [["2027-01-01", "Read A."]];
const rows: FixtureRow[] = [{ path: "src/zz-a.ts", inputs: [SHARED], notes: A_NOTES }, { path: "src/zz-b.ts", inputs: [SHARED], notes: [["2027-01-01", "Read B."]] }, { path: "src/zz-c.ts", notes: [["2027-01-01", "Read C."]] }];
const rowsWith = (reason: string): string => policyFiles(files0, rows.map((row, i) => (i === 0 ? { ...row, reason } : row)))[SPAWN_POLICY]!;
/** zz-shared.ts at `text`, and its stamp. */
const sharedAt = (text: string): Files => ({ [SHARED]: text, ...stampsOf({ [SHARED]: text }, [SHARED]) });

git("init", "-q", "-b", "main");
const support = ["CLAUDE.md", "tsconfig.json", "package.json", "src/cli/sync-stdio.ts", "src/launch-diagnostics.ts", "src/secret-redact.ts", "src/secret-argv.ts", "src/symlinked-modules-guard.ts", ...closureOf(ENTRY), ...closureOf("src/cli/test-deps.ts"), ...readNamesSafe(join(ROOT, "report-template")).filter((name) => name.endsWith(".mjs")).map((name) => `report-template/${name}`)];
write(Object.fromEntries(support.map((path) => [path, read(path)])));
write({ ...files0, "src/zz-plain.ts": plain(), "src/zz-clash.ts": "export const clash = 0;\n", ...policyFiles(files0, rows) });
const main0 = commitAll("main 0");
// A side branch that main later merges: its commit is an ancestor of main that main itself never pointed at.
const side = commitOn(main0, { "src/zz-side.ts": "export const side = 1;\n" }, "side work");
const main1 = commitOn(main0, { ...sharedAt(shared(1)), ...notesOf("src/zz-a.ts", [["2027-01-03", "Main 1: shared grew."]]), "src/zz-plain.ts": plain("first") }, "main 1");
const main2 = commitOn(main1, { ...sharedAt(shared(2)), ...notesOf("src/zz-a.ts", [["2027-01-04", "Main 2: shared grew again."]]) }, "main 2");
const mainTip = mergeOn(main2, side, {}, "Merge the side branch");
git("branch", "-f", "main", mainTip);
// GitLab #2614: an MR's base must be in the history of the checkout the gate runs from, so the gate here is the
// fixture's own copy of the tool, started from a checkout of the fixture's main (moved to the main each row names).
const mainCheckout = join(scratch, "main-checkout");
git("worktree", "add", "-q", "--detach", mainCheckout, mainTip);
symlinkSync(join(ROOT, "node_modules"), join(mainCheckout, "node_modules"));

// `.gitlab-ci.yml` makes the operator's sign-off required beside the three reviews of a High change.
const branchWork: Files = { ...sharedAt(shared(0, EXTRA)), ...notesOf("src/zz-a.ts", [["2027-01-03", "Branch: one more statement in shared."]]), "src/zz-plain.ts": plain("one", "ninth"), ".gitlab-ci.yml": "# fixture\n" };
const reviewed = commitOn(main0, branchWork, "the reviewed work");

// The resolution the runbook prescribes: git's merge of everything, and the stamp of the merged source.
const resolved1 = stampsOf({ [SHARED]: shared(1, EXTRA) }, [SHARED]);
const resolved2 = stampsOf({ [SHARED]: shared(2, EXTRA) }, [SHARED]);
const merged1 = mergeOn(reviewed, main1, resolved1);
const merged2 = mergeOn(merged1, main2, resolved2);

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

describe("the gate carries verdicts across a merge of main that only re-stamps (GitLab #3495, #3780)", () => {
  it("accepts every verdict, the operator's among them, and names each one, its head and the merge; post-gate names them too", () => {
    expect(tryGit("merge-tree", "--write-tree", "--no-messages", "--name-only", reviewed, main1).stdout.split("\n").slice(1).filter(Boolean), "the stamp is what git left to resolve by hand").toEqual([SHARED_STAMP]);
    // At main 1: the later mains conflict with this head again, which the gate refuses whatever the verdicts are (below).
    const { status, json } = gate(merged1, all(reviewed), main1);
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
  const at = (extra: Files = {}, message?: string) => mergeOn(reviewed, main1, { ...resolved1, ...extra }, message);
  const refused: [string, () => { from?: string; head: string; main?: string }, string][] = [
    ["a second file resolved by hand", () => {
      const from = commitOn(reviewed, { "src/zz-clash.ts": "export const clash = 1;\n" });
      const main = commitOn(main1, { "src/zz-clash.ts": "export const clash = 2;\n" });
      return { from, main, head: mergeOn(from, main, { ...resolved1, "src/zz-clash.ts": "export const clash = 3;\n" }) };
    }, 'resolved by hand a file that is no stamp of the spawn policy: "src/zz-clash.ts"'],
    ["a conflict in the rows resolved by hand", () => {
      const from = commitOn(reviewed, { [SPAWN_POLICY]: rowsWith("The branch reads only the fixed word `run`.") });
      const main = commitOn(main1, { [SPAWN_POLICY]: rowsWith("Main reads only the fixed word `run`.") });
      return { from, main, head: mergeOn(from, main, { ...resolved1, [SPAWN_POLICY]: rowsWith("The branch reads only the fixed word `run`.") }) };
    }, `resolved by hand a file that is no stamp of the spawn policy: "${SPAWN_POLICY}"`],
    ["an extra change to a file git merged by itself", () => ({ head: at({ "src/zz-plain.ts": `${plain("first", "ninth")}export const extra = 1;\n` }) }), `holds a change that is not git's own merge of its parents: "src/zz-plain.ts"`],
    ["a file the merge commit adds", () => ({ head: at({ "src/zz-new.ts": "export const extra = 1;\n" }) }), `holds a change that is not git's own merge of its parents: "src/zz-new.ts"`],
    ["a reason the merge commit rewrites", () => ({ head: at({ [SPAWN_POLICY]: rowsWith("Another reason, for the fixed word `run`.") }) }), `holds a change that is not git's own merge of its parents: "${SPAWN_POLICY}"`],
    ["a note the merge commit adds", () => ({ head: at(notesOf("src/zz-b.ts", [["2027-01-05", "Read again."]])) }), 'holds a change that is not git\'s own merge of its parents: "src/secret-spawn-policy/notes/'],
    ["main's own stamp taken whole", () => ({ head: at(stampsOf({ [SHARED]: shared(1) }, [SHARED])) }), `${SHARED_STAMP} at`],
    ["the branch's own stamp taken whole", () => ({ head: at(stampsOf({ [SHARED]: shared(0, EXTRA) }, [SHARED])) }), `is not the stamp the spawn guard computes from the merged ${SHARED}`],
    ["a wrong stamp of a file neither side changed", () => ({ head: at({ [stampPath("src/zz-c.ts")]: "version 3\n" }) }), "is not the stamp the spawn guard computes from the merged src/zz-c.ts"],
    ["a merge whose other parent is not on main", () => ({ head: mergeOn(reviewed, commitOn(main1, { "src/zz-stray.ts": "export const stray = 1;\n" }), resolved1) }), "is not a commit of main (it is not on the first-parent history of"],
    ["a rebase that is not identical", () => ({ head: commitOn(main1, { ...branchWork, [SHARED]: shared(1, EXTRA), ...resolved1, "src/zz-plain.ts": plain("first", "ninth") }, "the reviewed work") }), "the rebase changed, added or dropped a commit"],
    ["parents with two merge bases", () => {
      const early = commitOn(main0, { "src/zz-early.ts": "export const early = 1;\n" }, "early branch work");
      const main = mergeOn(main1, early, {}, "Merge the early work");
      const from = commitOn(mergeOn(early, main1, {}), { ...branchWork, [SHARED]: shared(1, EXTRA), ...resolved1, "src/zz-plain.ts": plain("first", "ninth") });
      return { from, main, head: mergeOn(from, main, {}) };
    }, "have 2 merge bases, not one"],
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

  // GitLab #3767: the gate no longer runs without --main-sha, so there is no answer to carry a verdict into.
  it("does not run without --main-sha, and names the flag", () => {
    expect(() => gate(merged1, all(reviewed), null)).toThrow("gate needs --main-sha <main's tip, as GitHub reports it");
  });

  it("reads main from --main-sha, not from a ref the checkout under review can move", () => {
    const stray = commitOn(main1, { "src/zz-stray.ts": "export const stray = 2;\n" });
    const head = mergeOn(reviewed, stray, resolved1);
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

// GitLab #3780 (operator ruling 2026-12-28): the gate merges the head with main in memory and refuses a wrong stamp there.
describe("the gate judges the spawn policy of the head merged with main (GitLab #3780)", () => {
  type Judged = Gate & { mergedSpawnPolicy: string[] };
  const judged = (head: string, main: string): { status: number | null; json: Judged } => gate(head, all(head), main) as { status: number | null; json: Judged };

  it("passes two changes to different statements of one file, and refuses a clean merge whose stamp nobody made", () => {
    // Main adds a row that names zz-plain.ts, stamped as main has it. The branch, whose policy names no such file, edited it.
    const named = rows.map((row, i) => (i === 2 ? { ...row, inputs: ["src/zz-plain.ts"] } : row));
    const main = commitOn(main0, policyFiles({ ...files0, "src/zz-plain.ts": plain() }, named));
    const head = commitOn(main0, { ".gitlab-ci.yml": "# fixture\n", "src/zz-plain.ts": plain("one", "ninth") });
    expect(tryGit("merge-tree", "--write-tree", "--no-messages", main, head).status, "git merges the two without a conflict").toBe(0);
    const wrong = judged(head, main);
    expect({ status: wrong.status, missing: wrong.json.missing, blocking: wrong.json.blocking, ok: wrong.json.ok }).toEqual({ status: 1, missing: [], blocking: [], ok: false });
    expect(wrong.json.mergedSpawnPolicy).toEqual([expect.stringContaining(`stale stamp ${stampPath("src/zz-plain.ts")}: src/zz-plain.ts is not what was reviewed`)]);
    // The same head against a main that does not name the file is right, and the gate passes.
    const right = judged(head, main0);
    expect({ status: right.status, merged: right.json.mergedSpawnPolicy, ok: right.json.ok }).toEqual({ status: 0, merged: [], ok: true });
  });

  // 626-R1-1: a head that changes the format and its stamps together is right by its own rules and wrong by main's, and the
  // refusal told its author to re-stamp. Which way through it has is undecided (GitLab #4368): it is still refused.
  describe("when the head changes what decides the stored format", () => {
    const STORE = "src/spawn-policy-store.ts";
    const FINGERPRINT = "src/spawn-policy-fingerprint.ts";
    // The gate case runs the fixture's own copy of the tool, so the format code it commits is the real one.
    const lock = (version: string, other = "1.0.0"): string => `lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      semver:\n        specifier: ^1.0.0\n        version: ${other}\n      typescript:\n        specifier: ^5.8.0\n        version: ${version}\n\n  site:\n    dependencies:\n      typescript:\n        specifier: ^5.8.0\n        version: 5.0.0\n`;
    const code: Files = { [STORE]: read(STORE), [FINGERPRINT]: read(FINGERPRINT), "pnpm-lock.yaml": lock("5.9.3") };
    const mainOf = (): string => commitOn(main0, code, "the format code");
    const restamped = (): Files => Object.fromEntries(Object.entries(stampsOf(files0, [SHARED])).map(([path, text]) => [path, text.replace("version 3", "version 4")]));
    const CAUSE = /^the merge with main changes what decides the spawn policy's format: (.*)\. This gate judges the merged policy by main's format and cannot judge another \(GitLab #4368\)/;
    const causeOf = (main: string, files: Files): { cause: string | undefined; rest: string[] } => {
      const [first = "", ...rest] = mergedPolicyErrors([repo], main, commitOn(main, files));
      const cause = CAUSE.exec(first)?.[1];
      return { cause, rest: cause === undefined ? [first, ...rest] : rest };
    };

    it("names that as the cause, before the errors it can explain, and still refuses", () => {
      const main = mainOf();
      const version = { [FINGERPRINT]: read(FINGERPRINT).replace('STAMP_HEADER = "version 3"', 'STAMP_HEADER = "version 4"'), ...restamped() };
      const through = judged(commitOn(main, version), main);
      expect({ status: through.status, ok: through.json.ok }).toEqual({ status: 1, ok: false });
      expect(through.json.mergedSpawnPolicy).toEqual([expect.stringMatching(CAUSE), expect.stringContaining(`${SHARED_STAMP} is not a stamp of this version`)]);
      expect(causeOf(main, version).cause).toBe(FINGERPRINT);
      const field = JSON.parse(rowsWith("A new reason.")) as { entries: Record<string, unknown>[] };
      field.entries[0]!.approvedBy = "someone";
      expect(causeOf(main, { [STORE]: `${read(STORE)}export const approvedBy = "text";\n`, [SPAWN_POLICY]: `${JSON.stringify(field, null, 2)}\n` })).toEqual({ cause: STORE, rest: [expect.stringContaining("entries[0].approvedBy")] });
      const printer = causeOf(main, { "pnpm-lock.yaml": lock("6.0.0"), [SHARED_STAMP]: "version 3\nanother print\n" });
      expect(printer).toEqual({ cause: "the TypeScript version in pnpm-lock.yaml (5.9.3 to 6.0.0), whose printer stamps are made with", rest: [expect.stringContaining(`stale stamp ${SHARED_STAMP}`)] });
    });

    it("does not claim it for a wrong stamp beside a comment or another package, nor refuse a format change with no error", () => {
      const main = mainOf();
      const wrong = { [SHARED_STAMP]: "version 3\nwrong\n" };
      for (const beside of [{}, { [STORE]: `// a comment\n${read(STORE)}` }, { "pnpm-lock.yaml": lock("5.9.3", "2.0.0") }] as Files[]) expect(causeOf(main, { ...wrong, ...beside })).toEqual({ cause: undefined, rest: [expect.stringContaining(`stale stamp ${SHARED_STAMP}`)] });
      expect(mergedPolicyErrors([repo], main, commitOn(main, { [STORE]: `${read(STORE)}export const more = "text";\n` }))).toEqual([]);
    });
  });

  it("refuses a head that does not merge cleanly, naming the file, whatever its verdicts say", () => {
    const { status, json } = judged(merged1, mainTip);
    expect({ status, missing: json.missing, ok: json.ok }).toEqual({ status: 1, missing: [], ok: false });
    expect(json.mergedSpawnPolicy).toEqual([expect.stringContaining(`does not merge cleanly with main's ${mainTip} (${JSON.stringify(SHARED_STAMP)})`)]);
  });

  it("gives the reason when git makes no merge, and reads commits from either repository", () => {
    expect(mergedPolicyErrors([repo], mainTip, "1".repeat(40))).toEqual([expect.stringMatching(/was not merged with main's .* so the merged spawn policy was not judged: /)]);
    const apart = join(scratch, "apart.git");
    git("init", "-q", "--bare", apart);
    expect(mergedPolicyErrors([apart], mainTip, merged2), "a repository that holds neither commit").toHaveLength(1);
    expect(mergedPolicyErrors([apart, repo], mainTip, merged2)).toEqual([]);
  });
});

// Each row changes what plain git answers in the checkout without changing a commit. The gate's answer is the commits'.
describe("the gate judges the stored commits, whatever else the checkout's repository holds (GitLab #3495)", () => {
  const PLAIN = "src/zz-plain.ts";
  // The merge base as it would read with main 1's edit already in it: git's merge then drops that edit.
  const otherTree = (): string => git("rev-parse", `${commitOn(main0, { [PLAIN]: plain("first") }, "another tree")}^{tree}`);
  const dropsMainsEdit = (): string => mergeOn(reviewed, main1, { ...resolved1, [PLAIN]: plain("one", "ninth") });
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
    ["a trailer setting", () => mergeOn(reviewed, main1, resolved1, "Merge main\n\nCensus-Ack: src/zz-a.ts#*"), () => {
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
  const at = (message?: string): string => mergeOn(reviewed, main1, resolved1, message);
  const raw = (tree: string, ...parents: string[]): string => git("commit-tree", `${tree}^{tree}`, ...parents.flatMap((parent) => ["-p", parent]), "-m", "raw");

  it("answers as the gate does, and leaves nothing in the repository or the temporary folder", () => {
    const before = [git("count-objects", "-v"), readNamesSafe(tmpdir()).filter((name) => name.startsWith("harvey-merge-")).length];
    expect(bind(merged2)).toMatchObject({ binding: "policy-merge", carried: { from: reviewed } });
    expect([git("count-objects", "-v"), readNamesSafe(tmpdir()).filter((name) => name.startsWith("harvey-merge-")).length]).toEqual(before);
  });

  const shapes: [string, () => { head: string; from?: string; main?: string }, string][] = [
    ["an ordinary commit after the merge", () => ({ head: commitOn(merged1, {}, "one more") }), "is not a merge of main: it has 1 parent(s), not two"],
    ["an ordinary commit before the merge", () => ({ head: mergeOn(commitOn(reviewed, {}, "one more"), main1, resolved1) }), "is not a merge of main: it has 1 parent(s), not two"],
    ["a merge of three parents", () => ({ head: raw(merged1, reviewed, main1, side) }), "it has 3 parent(s), not two"],
    ["a merge with main, itself a merge commit, as its first parent", () => ({ head: raw(merged1, mergeOn(main0, side, {}), reviewed) }), "not the previous head"],
    ["a commit of a branch main merged, which main never pointed at", () => ({ head: mergeOn(reviewed, side, {}) }), "is not a commit of main"],
    ["a commit of main newer than the main the gate was given", () => ({ head: merged1, main: main0 }), "is not a commit of main"],
    ["a merge of a commit of main the branch already held, which changes nothing", () => ({ from: merged2, head: raw(merged2, merged2, main1) }), `merges ${main1}, which the branch already held`],
    ["an executable stamp", () => {
      git("checkout", "-q", "--detach", merged1);
      chmodSync(join(repo, SHARED_STAMP), 0o755);
      git("add", "-A");
      const tree = git("write-tree");
      git("reset", "-q", "--hard");
      return { head: git("commit-tree", tree, "-p", reviewed, "-p", main1, "-m", "raw") };
    }, `${SHARED_STAMP} is not an ordinary file`],
    ["a stamp that is a link", () => {
      git("checkout", "-q", "--detach", merged1);
      rmSync(join(repo, SHARED_STAMP));
      symlinkSync("zz-c.ts.stamp", join(repo, SHARED_STAMP));
      git("add", "-A");
      const tree = git("write-tree");
      git("reset", "-q", "--hard");
      return { head: git("commit-tree", tree, "-p", reviewed, "-p", main1, "-m", "raw") };
    }, `${SHARED_STAMP} is not an ordinary file`],
    ["a merge message that acknowledges environment census rows", () => ({ head: at("Merge main\n\nCensus-Ack: src/zz-a.ts#*") }), "names Census-Ack"],
    ["a merge message that names the acknowledgement in other letters, outside its trailers", () => ({ head: at("Merge main\n\ncensus-ACK: src/zz-a.ts#*\n\nMore words.") }), "names Census-Ack"],
    ["a merge commit that declares a text encoding", () => ({ head: git("-c", "i18n.commitEncoding=ISO-8859-1", "commit-tree", `${merged1}^{tree}`, "-p", reviewed, "-p", main1, "-m", "raw") }), "declares a text encoding"],
    ["a stamp of a file the merge does not hold", () => {
      git("checkout", "-q", "--detach", reviewed);
      git("rm", "-q", "src/zz-b.ts");
      const from = commitAll("remove zz-b.ts");
      return { from, head: mergeOn(from, main1, { ...resolved1, [stampPath("src/zz-b.ts")]: "version 3\n" }) };
    }, '"src/zz-b.ts", which src/secret-spawn-policy/stamps/src/zz-b.ts.stamp stamps, is not an ordinary file'],
    ["a main that is a ref, not a full sha", () => ({ head: merged1, main: "main" }), "main's tip was not given as a full sha"],
    ["a main the checkout does not hold", () => ({ head: merged1, main: "1".repeat(40) }), `git rev-list of ${"1".repeat(40)} failed`],
  ];
  it.each(shapes)("voids the verdict on %s", (_label, build, reason) => {
    const { from, head, main } = build();
    expect(bind(head, from, main)).toEqual({ binding: "stale", detail: expect.stringContaining(reason) });
  });

  // A command that fails is no answer, never an empty one: each row makes one of the proof's own reads fail or lie.
  const reads: [string, RegExp, string | undefined, string][] = [
    ["the list of new commits", /^rev-list --first-parent --parents/, undefined, "git rev-list of the new commits failed"],
    ["the merge bases", /^merge-base --all/, undefined, "have 0 merge bases, not one"],
    ["the merge commit", /^cat-file commit/, undefined, "was not read"],
    ["the merge commit's own bytes", /^cat-file commit/, "tree 0\n\nMerge main\n", "do not hash to its id"],
    ["the stamp's tree entry", /^ls-tree -z/, undefined, "is not an ordinary file at"],
    ["the stamp's bytes", /^cat-file (?:--batch|blob)/, undefined, "is not an ordinary file at"],
  ];
  it.each(reads)("voids the verdict when git does not give %s", (_label, command, answer, reason) => {
    const stored = storedObjectsGit(repo);
    const failing: Git = (args, read) => (command.test(args.join(" ")) ? answer : stored(args, read));
    expect(policyMergeBinding(reviewed, merged1, mainTip, repo, failing)).toEqual({ binding: "stale", detail: expect.stringContaining(reason) });
  });

  it("gives no answer for a recomputed merge it cannot name or compare", () => {
    expect(automaticMergeDifference(repo, "main", main1, merged1)).toBe("a commit of the merge is not named by a full sha");
    expect(automaticMergeDifference(repo, reviewed, main1, "1".repeat(40))).toContain("git diff failed");
  });

  it("does not let the repository's configuration or attributes choose the merge it is compared with", () => {
    const from = commitOn(reviewed, { "src/zz-clash.ts": "export const clash = 1;\n" });
    const main = commitOn(main1, { "src/zz-clash.ts": "export const clash = 2;\n" });
    const head = mergeOn(from, main, { ...resolved1, "src/zz-clash.ts": "export const clash = 1;\nexport const clash = 2;\n" });
    const attributes = join(repo, ".git", "info", "attributes");
    mkdirSync(dirname(attributes), { recursive: true });
    writeFileSync(attributes, "src/zz-clash.ts merge=union\n");
    try {
      expect(tryGit("merge-tree", "--write-tree", "--no-messages", "--name-only", from, main).stdout, "git in the repository itself reports no conflict there").not.toContain("src/zz-clash.ts");
      expect(bind(head, from, main)).toEqual({ binding: "stale", detail: expect.stringContaining('resolved by hand a file that is no stamp of the spawn policy: "src/zz-clash.ts"') });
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
