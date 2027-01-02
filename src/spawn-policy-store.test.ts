import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { policyPaths } from "./review-scope.js";
import { parsedSource, printedParts, SOURCE_EXTENSIONS, sourceFingerprintV2, sourceStamp, stampDigest, STAMP_HEADER } from "./spawn-policy-fingerprint.js";
import { diskPolicyTree, noteFile, notesFolder, printedRows, readSpawnPolicy, SPAWN_POLICY, SPAWN_POLICY_FOLDER, stampPatch, stampPath, type PolicyTree } from "./spawn-policy-store.js";
import { notesOf, policyFiles, rowKey, stampsOf, type Files } from "./cli/spawn-policy-test-support.js";

// GitLab #3780: the stored policy is put back together in the shape the spawn guard checks, and nothing in it that no row
// accounts for, or that is not what was reviewed, passes.
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const treeOf = (files: Files): PolicyTree => ({ folder: Object.keys(files).filter((path) => path.startsWith(`${SPAWN_POLICY_FOLDER}/`)), read: (path) => files[path] });
const messages = (files: Files): string => readSpawnPolicy(treeOf(files)).errors.map(({ message }) => message).join("\n");

const sources: Files = { "src/a.ts": "export const a = 1;\nexport const b = 2;\n", "src/b.ts": "export function b(): void {}\n", "src/q.sql": "select 1;\n" };
const good: Files = { ...sources, ...policyFiles(sources, [{ path: "src/a.ts", inputs: ["src/b.ts", "src/q.sql"], notes: [["2027-01-02", "Second."], ["2027-01-01", "First."]] }, { path: "src/b.ts", notes: [["2027-01-01", "Read."]] }]) };
const A = rowKey("src/a.ts");
type Rows = { schemaVersion: number; sourceRoot: string; entries: (Record<string, unknown> & { provenance: Record<string, unknown> & { inputs: Record<string, unknown>[] } })[]; templates: unknown[] };
const withRows = (change: (rows: Rows) => void): Files => {
  const rows = JSON.parse(good[SPAWN_POLICY]!) as Rows;
  change(rows);
  return { ...good, [SPAWN_POLICY]: printedRows(rows) };
};
const without = (path: string): Files => Object.fromEntries(Object.entries(good).filter(([name]) => name !== path));

describe("the stored spawn policy (GitLab #3780)", () => {
  it("is read in the one-file shape the guard checks: each path with its stamp's digest, each row with its notes in date order", () => {
    const { policy, errors } = readSpawnPolicy(treeOf(good));
    expect(errors).toEqual([]);
    const digest = (path: string): string => stampDigest(sourceStamp(path, sources[path]!));
    expect((policy.entries as unknown[])[0]).toMatchObject({
      callKey: A, reviewedSourceSha256: digest("src/a.ts"),
      provenance: { reviewer: "fixture", evidence: "First. Second.", inputs: [{ path: "src/b.ts", sourceSha256: digest("src/b.ts") }, { path: "src/q.sql", sourceSha256: digest("src/q.sql") }] },
    });
  });

  const note = noteFile(A, "2027-01-01", "First.").path;
  const refused: [string, Files, string][] = [
    ["a source changed since its stamp", { ...good, "src/b.ts": "export function b(): void { b(); }\n" }, `stale stamp ${stampPath("src/b.ts")}: src/b.ts is not what was reviewed`],
    ["a changed non-source file", { ...good, "src/q.sql": "select 2;\n" }, `stale stamp ${stampPath("src/q.sql")}`],
    ["a missing stamp", without(stampPath("src/b.ts")), `missing stamp ${stampPath("src/b.ts")}`],
    ["a stamp of another version", { ...good, [stampPath("src/b.ts")]: good[stampPath("src/b.ts")]!.replace(STAMP_HEADER, "version 2") }, "is not a stamp of this version"],
    ["a stamp with a conflict marker", { ...good, [stampPath("src/b.ts")]: `${good[stampPath("src/b.ts")]!}>>>>>>> main\n` }, `stale stamp ${stampPath("src/b.ts")}`],
    ["a stamp whose name line alone differs", { ...good, [stampPath("src/b.ts")]: good[stampPath("src/b.ts")]!.replace("function b", "function c") }, `stale stamp ${stampPath("src/b.ts")}`],
    ["a stamp of a file no row names", { ...good, ...stampsOf({ "src/c.ts": "" }, ["src/c.ts"]) }, "is the stamp of a file no row names"],
    ["a named file the tree does not hold", without("src/b.ts"), "src/b.ts, which src/a.ts#run:spawnSync:1, src/b.ts#run:spawnSync:1 names, is not an ordinary file"],
    ["a path outside the repository", withRows((rows) => { rows.entries[0]!.provenance.inputs[0]!.path = "../b.ts"; }), '"../b.ts", which src/a.ts#run:spawnSync:1 names, is not a path inside the repository'],
    ["an edited note", { ...good, [note]: "First, reworded.\n" }, `${note} is not named for its content`],
    ["a note with no date in its name", { ...without(note), [`${notesFolder(A)}note.note`]: "First.\n" }, "is not named for its content: a new note is named <YYYY-MM-DD>-"],
    ["a note without its newline", { ...good, [note]: "First." }, "must hold the note's text and one newline"],
    ["a note of a row that is gone", { ...good, ...notesOf("src/c.ts", [["2027-01-01", "Read."]]) }, "belongs to no row"],
    ["a file of neither kind", { ...good, [`${SPAWN_POLICY_FOLDER}/README.note`]: "x\n" }, "belongs to no row"],
    ["an old-format row", withRows((rows) => { Object.assign(rows.entries[1]!, { reviewedSourceSha256: "a".repeat(64), fingerprintVersion: 2 }); rows.entries[1]!.provenance.evidence = "Read."; }), "entries[1].provenance.evidence (src/b.ts#run:spawnSync:1) is not a field of a row"],
    ["a fingerprint beside an input", withRows((rows) => { rows.entries[0]!.provenance.inputs[1]!.sourceSha256 = "a".repeat(64); }), "entries[0].provenance.inputs[1].sourceSha256 (src/a.ts#run:spawnSync:1) is not a field of a row"],
    ["an unreviewed field inside a field that holds text", withRows((rows) => { rows.entries[0]!.reason = { text: "x" }; }), "entries[0].reason.text"],
    ["an unknown field beside the rows", { ...good, [SPAWN_POLICY]: printedRows({ ...JSON.parse(good[SPAWN_POLICY]!) as Rows, note: "x" }) }, "unknown field note"],
    ["a key written twice, which the JSON reader drops", { ...good, [SPAWN_POLICY]: good[SPAWN_POLICY]!.replace('"disposition": "no-target-secret"', '"disposition": "guarded",\n      "disposition": "no-target-secret"') }, "writes a key twice"],
    ["the one-file format", { ...good, [SPAWN_POLICY]: printedRows({ schemaVersion: 1, sourceRoot: "src", entries: [] }) }, "has schemaVersion 1, not 2"],
    ["a rows file that is not JSON", { ...good, [SPAWN_POLICY]: "<<<<<<< HEAD\n" }, "is not an ordinary file holding a JSON object"],
    ["no rows file", without(SPAWN_POLICY), "is not an ordinary file holding a JSON object"],
  ];
  it.each(refused)("refuses %s", (_label, files, reason) => {
    expect(messages(good)).toBe("");
    expect(messages(files)).toContain(reason);
  });

  it("names every row that depends on a stale file, once for the file", () => {
    const { errors } = readSpawnPolicy(treeOf({ ...good, "src/b.ts": "export function b(): number { return 1; }\n" }));
    expect(errors).toHaveLength(1);
    expect(errors[0]!.message).toContain(`Rows: ${A}, ${rowKey("src/b.ts")}`);
  });

  it("reads an ordinary file only, in a working tree: no link, and nothing under one", () => {
    const dir = mkdtempSync(join(tmpdir(), "spawn-policy-store-"));
    try {
      for (const [path, text] of Object.entries(good)) {
        mkdirSync(dirname(join(dir, path)), { recursive: true });
        writeFileSync(join(dir, path), text);
      }
      const errors = (): string => readSpawnPolicy(diskPolicyTree(dir)).errors.map(({ message }) => message).join("\n");
      expect(errors()).toBe("");
      const stamp = join(dir, stampPath("src/b.ts"));
      writeFileSync(join(dir, "elsewhere"), readFileSync(stamp));
      rmSync(stamp);
      symlinkSync(join(dir, "elsewhere"), stamp);
      expect(errors()).toContain(`${stampPath("src/b.ts")} is not an ordinary file`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// 626-S1-1: the git launcher's row names operands that are constants of the store, which was no input of the row.
it("the real policy's git launcher row goes stale when the store's folder or stamp path changes", () => {
  const disk = diskPolicyTree(ROOT);
  const store = "src/spawn-policy-store.ts";
  const text = disk.read(store)!;
  for (const constant of ['SPAWN_POLICY_FOLDER = "src/secret-spawn-policy"', "STAMPS = `${SPAWN_POLICY_FOLDER}/stamps/`"]) {
    expect(text).toContain(constant);
    const edited = text.replace(constant, constant.replace("/s", "/other-s"));
    const errors = readSpawnPolicy({ ...disk, read: (path) => (path === store ? edited : disk.read(path)) }).errors.map(({ message }) => message);
    expect(errors).toEqual([expect.stringMatching(/^stale stamp src\/secret-spawn-policy\/stamps\/src\/spawn-policy-store\.ts\.stamp: .*Rows: src\/client-git\.ts#run:execFileSync:/)]);
  }
});

describe("a source's stamp (GitLab #3780)", () => {
  // The list of digests is as strict as one digest of the whole file only because the parts are the whole file.
  it("holds one part for each statement, and the parts are exactly the text the whole-file fingerprint covered", () => {
    const text = '#!/usr/bin/env node\n"use strict";\n// a comment\nimport fs from "node:fs";\nconst { a, b: [c] } = fs; /* gone */\nexport default function () {}\nclass K {}\nrun("x // kept");\n';
    const parts = printedParts("src/x.ts", text);
    expect(parts.map((part) => part.name)).toEqual(["before the first statement", "ExpressionStatement", 'import "node:fs"', "variable { a, b: [c] }", "function", "class K", "call run"]);
    expect(stampDigest(parts.map((part) => part.text).join(""))).toBe(sourceFingerprintV2("src/x.ts", text));
  });

  it("covers the whole of every file the policy names, and is one part only where there is one", () => {
    const paths = [...policyPaths(JSON.parse(readFileSync(join(ROOT, SPAWN_POLICY), "utf8")))].filter((path) => SOURCE_EXTENSIONS.has(path.slice(path.lastIndexOf("."))));
    expect(paths.length).toBeGreaterThan(0);
    const printer = ts.createPrinter({ removeComments: true });
    const wrong = paths.filter((path) => {
      const text = readFileSync(join(ROOT, path), "utf8");
      const parsed = parsedSource(path, text);
      const parts = printedParts(path, text, parsed);
      return parts.map((part) => part.text).join("") !== printer.printFile(parsed.source) || parts.some(({ name }) => name === "whole file" || name === "raw text");
    });
    expect(wrong).toEqual([]);
  });

  it("changes for a change in any statement, an added, removed or moved one, and the shebang; not for a comment", () => {
    const base = ["import a from \"a\";", "const b = 1;", "b;", "a(b);"];
    const stamp = (lines: readonly string[], first = "#!/bin/node\n"): string => sourceStamp("src/x.ts", `${first}${lines.join("\n")}\n`);
    const reviewed = stamp(base);
    for (const [i, line] of base.entries()) {
      expect(stamp(base.with(i, line.replace(/[ab]/, "z"))), `statement ${i} changed`).not.toBe(reviewed);
      expect(stamp(base.toSpliced(i, 1)), `statement ${i} removed`).not.toBe(reviewed);
      expect(stamp(base.toSpliced(i, 0, "0;")), `a statement added before ${i}`).not.toBe(reviewed);
    }
    expect(stamp([base[0]!, base[2]!, base[1]!, base[3]!])).not.toBe(reviewed);
    expect(stamp(base, "#!/bin/other\n")).not.toBe(reviewed);
    expect(stamp(base.map((line) => `${line} // a comment`))).toBe(reviewed);
  });

  it("takes a source the parser rejects, and a file that is no source, by all their text", () => {
    for (const [path, one, two] of [["src/broken.ts", "const = ; // a", "const = ; // b"], ["src/q.sql", "select 1; -- a", "select 1; -- b"]] as const) {
      expect(printedParts(path, one)).toEqual([{ name: "raw text", text: one }]);
      expect(sourceStamp(path, one)).not.toBe(sourceStamp(path, two));
    }
  });

  it("keeps a name on one line of printable characters, whatever the source writes", () => {
    const stamp = sourceStamp("src/x.ts", `const { a,\n\n  é } = f();\nimport "${"x".repeat(300)}";\n`);
    expect(stamp.split("\n").filter((_, i) => i > 0 && i % 2 === 0)).toEqual(["variable { a, ? }", `import "${"x".repeat(92)}`]);
  });

  // The guard prints this change; it must be one git applies, for a stamp changed at either end, in the middle, or absent.
  it("is re-stamped by the change the error carries, as git applies it", () => {
    const lines = Array.from({ length: 12 }, (_, i) => `const v${i} = ${i};`);
    const was = sourceStamp("src/x.ts", lines.join("\n"));
    const path = stampPath("src/x.ts");
    const dir = mkdtempSync(join(tmpdir(), "spawn-policy-patch-"));
    try {
      const cases: [string, string | undefined, string[]][] = [
        ["the first statement", was, lines.with(0, "const v0 = 9;")], ["the last", was, lines.with(11, "const v11 = 9;")], ["a middle one", was, lines.with(6, "const v6 = 9;")],
        ["both ends", was, lines.with(0, "let x;").with(11, "let y;")], ["an added one", was, lines.toSpliced(5, 0, "let z;")], ["every one removed but one", was, [lines[3]!]], ["no stamp yet", undefined, lines],
      ];
      for (const [label, before, after] of cases) {
        const now = sourceStamp("src/x.ts", after.join("\n"));
        rmSync(join(dir, "src"), { recursive: true, force: true });
        mkdirSync(dirname(join(dir, path)), { recursive: true });
        if (before !== undefined) writeFileSync(join(dir, path), before);
        const run = spawnSync("git", ["apply", "-"], { cwd: dir, input: stampPatch(path, before, now), encoding: "utf8", env: { PATH: process.env.PATH ?? "", GIT_CEILING_DIRECTORIES: dirname(dir) } });
        expect({ label, status: run.status, stderr: run.stderr }).toEqual({ label, status: 0, stderr: "" });
        expect(readFileSync(join(dir, path), "utf8"), label).toBe(now);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
