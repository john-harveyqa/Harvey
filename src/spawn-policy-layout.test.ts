import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { cleanCiEnv } from "./cli/ci-context-test-support.js";
import { sourceFingerprintV2 } from "./spawn-policy-fingerprint.js";
import { joinPolicy, layoutDifferences, splitPolicy, type MainsMove } from "./spawn-policy-layout.js";
import { noteFile, printedRows, readSpawnPolicy, SPAWN_POLICY, SPAWN_POLICY_FOLDER, stampPath, type PolicyTree } from "./spawn-policy-store.js";
import { policyFiles, stampsOf, type Files } from "./cli/spawn-policy-test-support.js";

// GitLab #3780, criterion 2: the move of the audited policy drops, re-points and re-stamps nothing, and the check that says
// so fails on a copy where one of those happened.
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const treeOf = (files: Files): PolicyTree => ({ folder: Object.keys(files).filter((path) => path.startsWith(`${SPAWN_POLICY_FOLDER}/`)), read: (path) => files[path] });
const readOf = (files: Files) => (path: string): string | undefined => files[path];

const sources: Files = { "src/a.ts": "export const a = 1;\n", "src/b.ts": "export const b = 1;\n", "src/g.ts": "export function guard(): void {}\n", "src/g.test.ts": "it(\"guards\", () => {});\n" };
const A = "src/a.ts#run:spawn:1";
const A2 = "src/a.ts#run:spawn:2";
const T = "src/b.ts#template:T";
type Evidence = Record<string, string>;
const evidence0: Evidence = { [A]: "Read A.  Two spaces, and `code`.", [A2]: "Read the second call.", [T]: "Read T." };
/** A one-file policy of `files`, with the fields in the orders today's rows have them. */
const oneFile = (files: Files, evidence: Evidence = evidence0, reason = "Only `run` is passed."): string => {
  const at = (path: string) => ({ path, sourceSha256: sourceFingerprintV2(path, files[path]!) });
  return printedRows({
    schemaVersion: 1, sourceRoot: "src",
    entries: [
      { path: "src/a.ts", symbol: "run", primitive: "spawn", callKey: A, argvSource: "Fixed `run`.", disposition: "guarded", reason, provenance: { reviewer: "one", evidence: evidence[A]!, inputs: [at("src/b.ts")] }, falsifier: "Pass a value.", reviewedSourceSha256: at("src/a.ts").sourceSha256, fingerprintVersion: 2, guard: { ...at("src/g.ts"), symbol: "guard" }, runtimeTests: [{ path: "src/g.test.ts", name: "guards", sourceSha256: at("src/g.test.ts").sourceSha256 }] },
      { argvSource: "Fixed `run`.", reason: "The second call passes `run` too.", falsifier: "Pass a value.", disposition: "no-target-secret", provenance: { reviewer: "two", evidence: evidence[A2]!, inputs: [] }, path: "src/a.ts", symbol: "run", primitive: "spawn", callKey: A2, reviewedSourceSha256: at("src/a.ts").sourceSha256, fingerprintVersion: 2 },
    ],
    templates: [{ templateKey: T, path: "src/b.ts", symbol: "T", templateSha256: "a".repeat(64), callKeys: ["k"], inputConstructor: { ...at("src/a.ts"), symbol: "a" }, guard: { ...at("src/g.ts"), symbol: "guard" }, consumer: { ...at("src/b.ts"), symbol: "b" }, reason: "Fixed.", provenance: { reviewer: "three", evidence: evidence[T]! }, falsifier: "Change it.", runtimeTests: [{ ...at("src/g.test.ts"), name: "guards", gate: "ordinary" }], fingerprintVersion: 2 }],
  });
};
const split = (text: string, files: Files, move?: MainsMove, today = "2027-01-05"): Files => Object.fromEntries(splitPolicy(text, { reviewed: readOf(files), current: readOf(files) }, today, move));
const old = oneFile(sources);
const moved: Files = { ...sources, ...split(old, sources) };
const pureMove: MainsMove = { before: old, after: treeOf(moved) };
const differences = (files: Files, text = old): string[] => layoutDifferences(text, readOf(sources), treeOf(files));

describe("the move of the spawn policy to its own folder (GitLab #3780)", () => {
  it("keeps every row, in order, with every reviewed field and every byte of its evidence", () => {
    expect(differences(moved)).toEqual([]);
    expect(readSpawnPolicy(treeOf(moved)).errors).toEqual([]);
    expect(Object.keys(moved).filter((path) => path.endsWith(".stamp")).sort()).toEqual(Object.keys(sources).map(stampPath).sort());
  });

  const rowsEdited = (find: string, replace: string): Files => {
    expect(moved[SPAWN_POLICY]).toContain(find);
    return { ...moved, [SPAWN_POLICY]: moved[SPAWN_POLICY]!.replace(find, replace) };
  };
  const rowsChanged = (change: (rows: { entries: Record<string, unknown>[] }) => void): Files => {
    const rows = JSON.parse(moved[SPAWN_POLICY]!) as { entries: Record<string, unknown>[] };
    change(rows);
    return { ...moved, [SPAWN_POLICY]: printedRows(rows) };
  };
  const firstNote = noteFile(A, "2027-01-01", evidence0[A]!).path;
  it.each<[string, () => Files, string]>([
    ["a dropped row", () => rowsChanged((rows) => rows.entries.splice(1, 1)), `${A2}: the row is gone`],
    ["a row re-pointed at the other occurrence", () => rowsEdited(`"callKey": "${A2}"`, `"callKey": "${A}"`), `${A2}: the row is gone`],
    ["an added row", () => rowsChanged((rows) => rows.entries.push({ ...rows.entries[1]!, callKey: "new" })), "new: the row is new"],
    ["a row listed twice", () => rowsChanged((rows) => rows.entries.push(rows.entries[1]!)), 'the rows under "entries" are in another order, or one is listed twice'],
    ["rows in another order", () => rowsChanged((rows) => rows.entries.reverse()), 'the rows under "entries" are in another order'],
    ["a changed reason", () => rowsEdited("The second call passes `run` too.", "The second call passes `run`."), `${A2}.reason differs`],
    ["a dropped field", () => rowsChanged((rows) => delete rows.entries[0]!.guard), `${A}.guard is gone`],
    ["a field no old row had", () => rowsChanged((rows) => Object.assign(rows.entries[1]!, { approved: true })), `${A2}.approved is new`],
    ["a fingerprint left in a row", () => rowsChanged((rows) => Object.assign(rows.entries[1]!, { reviewedSourceSha256: "a".repeat(64) })), `${A2}.reviewedSourceSha256 is new`],
    ["an input dropped from a row", () => rowsChanged((rows) => Object.assign(rows.entries[0]!.provenance as object, { inputs: [] })), `${A}.provenance.inputs differs`],
    ["an input re-pointed at another file", () => rowsEdited('"path": "src/b.ts"', '"path": "src/g.ts"'), `${A}.provenance.inputs[0].path differs`],
    ["a changed note", () => ({ ...moved, [firstNote]: `${evidence0[A]!.replace("  ", " ")}\n` }), `${A}: its notes are not the old evidence`],
    ["a dropped note", () => Object.fromEntries(Object.entries(moved).filter(([path]) => path !== firstNote)), `${A}: its notes are not the old evidence`],
    ["a stamp of other text", () => ({ ...moved, ...stampsOf({ "src/b.ts": "export const b = 2;\n" }, ["src/b.ts"]) }), `${A}: the stamp of src/b.ts is not its source's`],
    ["a field changed outside the rows", () => rowsEdited('"sourceRoot": "src"', '"sourceRoot": "lib"'), "the policy differs outside its rows"],
  ])("the comparison fails on %s", (_label, files, reason) => {
    expect(differences(files()).join("\n")).toContain(reason);
  });

  it("the comparison, and the move itself, refuse an old fingerprint that is not its source's", () => {
    const stale = old.replace(sourceFingerprintV2("src/g.ts", sources["src/g.ts"]!), "b".repeat(64));
    expect(differences(moved, stale)).toEqual([`${A}: sourceSha256 of src/g.ts is not its source's`]);
    expect(() => split(stale, sources)).toThrow("the one-file policy is stale; re-stamp it under the old rules first");
  });

  it("goes back: the one-file policy it came from, whatever order its fields were in", () => {
    const sorted = (value: unknown): unknown => (Array.isArray(value) ? value.map(sorted) : value && typeof value === "object" ? Object.fromEntries(Object.entries(value).sort(([a], [b]) => (a < b ? -1 : 1)).map(([key, child]) => [key, sorted(child)])) : value);
    const back = joinPolicy(treeOf(moved));
    expect(sorted(JSON.parse(back))).toEqual(sorted(JSON.parse(old)));
    expect(back).toBe(printedRows(JSON.parse(back)));
  });

  it("gives a ported branch main's own note files, and the branch's addition a file of its own", () => {
    const branch = oneFile(sources, { ...evidence0, [A]: `${evidence0[A]!} The branch read it again.`, [A2]: "Rewritten by the branch." });
    const ported = split(branch, sources, pureMove);
    const notes = (files: Files): string[] => Object.keys(files).filter((path) => path.endsWith(".note"));
    const own = [noteFile(A, "2027-01-05", "The branch read it again.").path, noteFile(A2, "2027-01-01", "Rewritten by the branch.").path];
    expect(notes(ported).filter((path) => !notes(moved).includes(path)).sort()).toEqual(own.sort());
    expect(notes(moved).filter((path) => !notes(ported).includes(path)), "a rewritten note replaces main's").toEqual([noteFile(A2, "2027-01-01", evidence0[A2]!).path]);
    expect(layoutDifferences(branch, readOf(sources), treeOf({ ...sources, ...ported }))).toEqual([]);
    expect(() => split(branch, sources, pureMove, "2027-01-01")).toThrow("an added note must be dated after");
  });

  // The pull request that moved the policy also changed code a row reviews, so it added to that row's text, inputs and notes.
  describe("when the move itself added to a row", () => {
    const moveNote = noteFile(A, "2027-01-02", "The move read its own change.");
    const entry = (files: Files): { argvSource: string; reason: string; provenance: { inputs: { path: string }[] } } => (JSON.parse(files[SPAWN_POLICY]!) as { entries: never[] }).entries[0]!;
    const withMove = (change: (row: ReturnType<typeof entry>) => void): MainsMove => ({ before: old, after: treeOf({ ...rowsChanged((rows) => change(rows.entries[0] as never)), [moveNote.path]: moveNote.text }) });
    const added = withMove((row) => {
      row.argvSource += " The move adds `merge`.";
      row.provenance.inputs.push({ path: "src/g.ts" });
    });
    const ported = (branch: string, move: MainsMove): Files => ({ ...sources, ...split(branch, sources, move) });

    it("keeps that beside the branch's own change to the same row", () => {
      const branch = oneFile(sources, { ...evidence0, [A]: `${evidence0[A]!} The branch read it again.` }, "The branch's reason.").replace("Fixed `run`.", "Fixed `run`. The branch adds `log`.");
      const files = ported(branch, added);
      expect(entry(files)).toMatchObject({ argvSource: "Fixed `run`. The branch adds `log`. The move adds `merge`.", reason: "The branch's reason.", provenance: { inputs: [{ path: "src/b.ts" }, { path: "src/g.ts" }] } });
      expect(files[moveNote.path]).toBe(moveNote.text);
      expect(layoutDifferences(branch, readOf(sources), treeOf(files), added)).toEqual([]);
      expect(layoutDifferences(branch, readOf(sources), treeOf(files)), "without the move named, what it added is a difference").not.toEqual([]);
      const { [moveNote.path]: _lost, ...without } = files;
      void _lost;
      expect(readSpawnPolicy(treeOf(files)).errors).toEqual([]);
      expect(layoutDifferences(branch, readOf(sources), treeOf(without), added)).toEqual([`the move's own note ${moveNote.path} is gone`]);
    });

    it("refuses a text both rewrote, and a move that added or removed a row", () => {
      const branch = oneFile(sources, evidence0, "The branch's reason.");
      expect(() => ported(branch, withMove((row) => { row.reason = "The move's reason."; }))).toThrow(`the branch and the move both changed ${A}.reason`);
      expect(() => ported(branch, { before: old, after: treeOf(rowsChanged((rows) => rows.entries.splice(1, 1))) })).toThrow(`the move added or removed the row ${A2}`);
    });

    it("refuses a move that holds main's evidence in other notes than one for each row", () => {
      const parts = [noteFile(A, "2027-01-01", "Read A."), noteFile(A, "2027-01-02", "Two spaces, and `code`.")];
      const { [firstNote]: _whole, ...rest } = moved;
      void _whole;
      const move = { before: old, after: treeOf({ ...rest, ...Object.fromEntries(parts.map(({ path, text }) => [path, text])) }) };
      expect(() => ported(oneFile(sources), move)).toThrow(`the move does not hold ${firstNote}`);
    });
  });
});

describe("porting a pull request across the move, as its author does it (GitLab #3780)", () => {
  const repo = mkdtempSync(join(tmpdir(), "spawn-policy-port-"));
  afterAll(() => rmSync(repo, { recursive: true, force: true }));
  const tryGit = (...args: string[]) => spawnSync("git", ["-C", repo, "-c", "user.name=Port fixture", "-c", "user.email=port@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...args], { encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: repo, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" } });
  const git = (...args: string[]): string => {
    const run = tryGit(...args);
    if (run.status !== 0) throw new Error(`git ${args.join(" ")}: ${run.stderr}`);
    return run.stdout.trim();
  };
  const commit = (files: Files): string => {
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, path)), { recursive: true });
      writeFileSync(join(repo, path), text);
    }
    git("add", "-A");
    git("commit", "-qm", "change");
    return git("rev-parse", "HEAD");
  };
  const cli = (...args: string[]) => spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(ROOT, "src/cli/spawn-policy-layout.ts"), ...args, "--repo", repo], { encoding: "utf8", env: cleanCiEnv() });
  const ran = (...args: string[]): string => {
    const run = cli(...args);
    expect({ args, status: run.status, stderr: run.stderr }).toEqual({ args, status: 0, stderr: "" });
    return run.stdout;
  };

  let [branchHead, evidence] = ["", ""];
  it("keeps the branch's notes, reasons and stamps beside main's, and merges the next main", () => {
    git("init", "-q", "-b", "main");
    const before = commit({ ...sources, [SPAWN_POLICY]: old });
    // The branch edits a named source, adds to one row's evidence and rewrites a reason, all in the one-file format.
    git("checkout", "-q", "-b", "branch");
    const branchSources = { ...sources, "src/b.ts": "export const b = 2;\n" };
    const branchText = oneFile(branchSources, { ...evidence0, [A]: `${evidence0[A]!} The branch read it again.` }, "The branch passes only `run`.");
    const branch = commit({ "src/b.ts": branchSources["src/b.ts"]!, [SPAWN_POLICY]: branchText });
    // Main moves the policy, in a commit that changes nothing else, and adds a note in the same pull request; then main changes another named file and adds a note.
    git("checkout", "-q", "main");
    git("checkout", "-q", "-b", "mover");
    ran("split", "--from", "HEAD");
    const layout = commit({});
    const moverNote = noteFile(A, "2027-01-02", "The mover read its own change.");
    commit({ [moverNote.path]: moverNote.text });
    git("checkout", "-q", "main");
    git("merge", "-q", "--no-ff", "-m", "merge the move", "mover");
    const move = git("rev-parse", "HEAD");
    expect(JSON.parse(ran("compare", "--from", before, "--to", layout))).toEqual({ rows: 3, sources: 4, stamps: 4, notes: 3, sourcesChanged: [], differences: [] });
    const later = noteFile(A, "2027-01-04", "Main read it too.");
    commit({ "src/g.ts": "export function guard(): void { guard(); }\n", ...stampsOf({ "src/g.ts": "export function guard(): void { guard(); }\n" }, ["src/g.ts"]), [later.path]: later.text });

    git("checkout", "-q", "branch");
    expect(tryGit("merge", "-q", "--no-commit", move).status, "the move conflicts with a branch that changed a row").not.toBe(0);
    ran("split", "--from", "HEAD", "--move", move);
    expect((JSON.parse(ran("compare", "--from", "HEAD", "--move", move)) as { differences: string[] }).differences).toEqual([]);
    commit({});
    expect(git("rev-parse", "HEAD^1")).toBe(branch);
    git("merge", "-q", "-m", "merge the later main", "main");
    const merged = treeOf(Object.fromEntries(git("ls-files").split("\n").map((path) => [path, readFileSync(join(repo, path), "utf8")])));
    const { policy, errors } = readSpawnPolicy(merged);
    expect(errors).toEqual([]);
    const row = (policy.entries as { reason: string; provenance: { evidence: string } }[])[0]!;
    expect(row.reason).toBe("The branch passes only `run`.");
    expect(row.provenance.evidence).toContain(evidence0[A]);
    expect(row.provenance.evidence).toContain("The branch read it again.");
    expect(row.provenance.evidence).toContain("Main read it too.");
    expect(row.provenance.evidence).toContain("The mover read its own change.");
    branchHead = branch;
    evidence = row.provenance.evidence;
  });

  it("reports what the branch does not hold, and goes back to one file", () => {
    const dropped = cli("compare", "--from", branchHead);
    expect({ status: dropped.status, text: dropped.stdout }).toMatchObject({ status: 1, text: expect.stringContaining(`${A}: its notes are not the old evidence`) });
    ran("join");
    const back = JSON.parse(readFileSync(join(repo, SPAWN_POLICY), "utf8")) as { schemaVersion: number; entries: { provenance: { evidence: string } }[] };
    expect({ version: back.schemaVersion, evidence: back.entries[0]!.provenance.evidence, left: git("ls-files", "--others", "--modified", "--exclude-standard").includes(SPAWN_POLICY_FOLDER) }).toEqual({ version: 1, evidence, left: true });
  });

  it("refuses to run without a commit to read, or with one that is none", () => {
    for (const [args, status, reason] of [[["split"], 1, "split needs --from"], [["compare", "--from", "no-such"], 1, "--from no-such is not a commit"], [["move"], 2, "the mode is split, compare or join"]] as const) {
      const run = cli(...args);
      expect({ status: run.status, stderr: run.stderr }).toEqual({ status, stderr: expect.stringContaining(reason) });
    }
  });
});

it("the fixture's own policy is a good one", () => {
  expect(readSpawnPolicy(treeOf({ ...sources, ...policyFiles(sources, [{ path: "src/a.ts", notes: [["2027-01-01", "Read."]] }]) })).errors).toEqual([]);
});
