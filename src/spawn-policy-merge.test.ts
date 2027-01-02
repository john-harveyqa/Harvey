import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { joinPolicy } from "./spawn-policy-layout.js";
import { diskPolicyTree, readSpawnPolicy, SPAWN_POLICY, SPAWN_POLICY_FOLDER, stampPath } from "./spawn-policy-store.js";
import { policyFiles, type Files, type FixtureRow } from "./cli/spawn-policy-test-support.js";

// GitLab #3780, criterion 1: two branches that change the audited spawn policy for reasons of their own merge without a
// conflict, and two that disagree still conflict. Real branches, merged by git both ways round; each pair is merged again
// with the same policy in the one-file format, which is what shows that a row here can fail.
const repo = mkdtempSync(join(tmpdir(), "spawn-policy-merge-"));
afterAll(() => rmSync(repo, { recursive: true, force: true }));
const tryGit = (...args: string[]) => spawnSync("git", ["-C", repo, "-c", "user.name=Merge fixture", "-c", "user.email=merge@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...args], { encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: repo, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" } });
const git = (...args: string[]): string => {
  const run = tryGit(...args);
  if (run.status !== 0) throw new Error(`git ${args.join(" ")}: ${run.stderr}`);
  return run.stdout.trim();
};
git("init", "-q", "-b", "main");

type State = { sources: Files; rows: FixtureRow[] };
type Layout = "folder" | "one file";
/** A commit on `parent` whose whole tree is `state`, its policy stored as `layout` says. */
function commit({ sources, rows }: State, layout: Layout, parent?: string): string {
  if (parent) git("checkout", "-q", "--detach", parent);
  git("rm", "-rq", "--ignore-unmatch", ".");
  const files = { ...sources, ...policyFiles(sources, rows) };
  const stored = layout === "folder" ? files : { ...sources, [SPAWN_POLICY]: joinPolicy({ folder: Object.keys(files).filter((path) => path.startsWith(`${SPAWN_POLICY_FOLDER}/`)), read: (path) => files[path] }) };
  for (const [path, text] of Object.entries(stored)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  }
  git("add", "-A");
  git("commit", "-q", "--allow-empty", "-m", "change");
  return git("rev-parse", "HEAD");
}
/** The files `git merge` leaves in conflict when `ours` merges `theirs`; the merge is committed when there are none. */
function merge(ours: string, theirs: string): string[] {
  git("checkout", "-q", "--detach", ours);
  const run = tryGit("merge", "-q", "--no-edit", theirs);
  const conflicts = git("diff", "--name-only", "--diff-filter=U").split("\n").filter(Boolean);
  if (run.status !== 0 && conflicts.length === 0) throw new Error(run.stderr);
  if (conflicts.length > 0) git("merge", "--abort");
  return conflicts;
}

// shared.ts is named by two rows. Its statements stand three lines apart, as functions in real files do.
const statement = (name: string, value: number): string => `export function ${name}(): number {\n  const fixed = "${name}";\n  return fixed.length + ${value};\n}\n\n`;
const shared = (values: Record<string, number>): string => Object.entries(values).map(([name, value]) => statement(name, value)).join("");
const VALUES = { one: 1, two: 2, three: 3, four: 4 };
const base: State = {
  sources: { "src/a.ts": "export const a = 1;\n", "src/b.ts": "export const b = 1;\n", "src/c.ts": "export const c = 1;\n", "src/shared.ts": shared(VALUES) },
  rows: [
    { path: "src/a.ts", inputs: ["src/shared.ts"], notes: [["2027-01-01", "Read A."]] },
    { path: "src/b.ts", inputs: ["src/shared.ts"], notes: [["2027-01-01", "Read B."]] },
    { path: "src/c.ts", notes: [["2027-01-01", "Read C."]] },
  ],
};
const row = (index: number, change: (row: FixtureRow) => FixtureRow) => ({ sources, rows }: State): State => ({ sources, rows: rows.map((one, i) => (i === index ? change(one) : one)) });
const source = (path: string, text: string) => ({ sources, rows }: State): State => ({ sources: { ...sources, [path]: text }, rows });
const note = (index: number, date: string, text: string) => row(index, (one) => ({ ...one, notes: [...one.notes, [date, text]] }));
const reason = (index: number, text: string) => row(index, (one) => ({ ...one, reason: text }));
const both = (...changes: ((state: State) => State)[]) => (state: State): State => changes.reduce((now, change) => change(now), state);

const STAMP = stampPath("src/shared.ts");
type Pair = [label: string, ours: (state: State) => State, theirs: (state: State) => State, folder: string[], oneFile: string[]];
const pairs: Pair[] = [
  ["change the reviewed text of different rows", reason(0, "Only the word `run` is passed."), reason(2, "Nothing but `run` is passed."), [], []],
  ["each add a note to one row, on one day", note(0, "2027-01-03", "Ours read it again."), note(0, "2027-01-03", "Theirs read it again."), [], [SPAWN_POLICY]],
  ["edit different statements of one source file that two rows name", source("src/shared.ts", shared({ ...VALUES, one: 10 })), source("src/shared.ts", shared({ ...VALUES, three: 30 })), [], [SPAWN_POLICY]],
  ["edit neighbouring statements of one source file", source("src/shared.ts", shared({ ...VALUES, two: 20 })), source("src/shared.ts", shared({ ...VALUES, three: 30 })), [], [SPAWN_POLICY]],
  ["do both at once: different statements, and a note each on a row that names the file", both(source("src/shared.ts", shared({ ...VALUES, one: 10 })), note(0, "2027-01-03", "Ours.")), both(source("src/shared.ts", shared({ ...VALUES, four: 40 })), note(0, "2027-01-04", "Theirs.")), [], [SPAWN_POLICY]],
  ["re-stamp the two files one row names", source("src/a.ts", "export const a = 2;\n"), source("src/shared.ts", shared({ ...VALUES, one: 10 })), [], []],
  ["edit the same statement", source("src/shared.ts", shared({ ...VALUES, two: 20 })), source("src/shared.ts", shared({ ...VALUES, two: 21 })), [STAMP, "src/shared.ts"], [SPAWN_POLICY, "src/shared.ts"]],
  ["give one row different reasons", reason(0, "Ours: only `run`."), reason(0, "Theirs: only `run`."), [SPAWN_POLICY], [SPAWN_POLICY]],
];

describe("two branches that change the spawn policy (GitLab #3780)", () => {
  const roots: Partial<Record<Layout, string>> = {};
  const merged = (layout: Layout, ours: Pair[1], theirs: Pair[2]): { conflicts: string[][]; errors: string[] } => {
    const root = (roots[layout] ??= commit(base, layout));
    const [a, b] = [commit(ours(base), layout, root), commit(theirs(base), layout, root)];
    const errors: string[] = [];
    const conflicts = [[a, b], [b, a]].map(([into, from]) => {
      const left = merge(into!, from!);
      if (left.length === 0 && layout === "folder") errors.push(...readSpawnPolicy(diskPolicyTree(repo)).errors.map(({ message }) => message));
      return left;
    });
    return { conflicts, errors };
  };

  it.each(pairs)("%s", (_label, ours, theirs, folder, oneFile) => {
    expect(merged("folder", ours, theirs), "the folder layout, merged both ways round, every stamp right in a clean result").toEqual({ conflicts: [folder, folder], errors: [] });
    expect(merged("one file", ours, theirs).conflicts, "the one-file format, merged both ways round").toEqual([oneFile, oneFile]);
  });

  it("keeps both notes after the merge", () => {
    expect(merged("folder", note(0, "2027-01-03", "Ours read it again."), note(0, "2027-01-03", "Theirs read it again.")).conflicts).toEqual([[], []]);
    const evidence = (readSpawnPolicy(diskPolicyTree(repo)).policy.entries as { provenance: { evidence: string } }[])[0]!.provenance.evidence;
    expect(evidence.split(". ").map((part) => part.replace(/\.$/, "")).sort()).toEqual(["Ours read it again", "Read A", "Theirs read it again"]);
    expect(readFileSync(join(repo, STAMP), "utf8")).toContain("function three\n");
  });
});
