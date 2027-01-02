// GitLab #3780: a small spawn policy in the layout src/spawn-policy-store.ts reads, for the tests that build repositories.
import { sourceStamp } from "../spawn-policy-fingerprint.js";
import { noteFile, printedRows, ROWS_VERSION, SPAWN_POLICY, stampPath } from "../spawn-policy-store.js";

export type Files = Record<string, string>;
export type FixtureRow = { path: string; inputs?: string[]; notes: [date: string, note: string][]; reason?: string };
export const rowKey = (path: string): string => `${path}#run:spawnSync:1`;

/** The stamp file of each of `paths`, for its text in `files`. */
export const stampsOf = (files: Files, paths: readonly string[]): Files => Object.fromEntries(paths.map((path) => [stampPath(path), sourceStamp(path, files[path]!)]));
export const notesOf = (path: string, notes: readonly [string, string][]): Files => Object.fromEntries(notes.map(([date, note]) => [noteFile(rowKey(path), date, note)] as const).map(([file]) => [file.path, file.text]));

/** The policy of a tree holding `files`, one row for each of `rows`, every stamp the one the guard computes. */
export function policyFiles(files: Files, rows: readonly FixtureRow[]): Files {
  const entries = rows.map(({ path, inputs = [], reason = `Only the fixed word \`run\` reaches the child of ${path}.` }) => ({
    path, symbol: "run", primitive: "spawnSync", callKey: rowKey(path), argvSource: `The fixed argv \`run\` of ${path}, with no value from elsewhere.`, disposition: "no-target-secret", reason,
    provenance: { reviewer: "fixture", inputs: inputs.map((input) => ({ path: input })) }, falsifier: `Pass a value from elsewhere to the child of ${path}.`,
  }));
  return {
    [SPAWN_POLICY]: printedRows({ schemaVersion: ROWS_VERSION, sourceRoot: "src", entries, templates: [] }),
    ...Object.assign({}, ...rows.map(({ path, notes }) => notesOf(path, notes))) as Files,
    ...stampsOf(files, [...new Set(rows.flatMap(({ path, inputs = [] }) => [path, ...inputs]))]),
  };
}

/**
 * What a fixture of the review gate holds as its spawn policy: a row whose file is beside it, so the gate's check of the
 * merged policy has a right answer there (this checkout's own policy names some 200 files a fixture does not copy).
 */
export function gateFixturePolicy(): Files {
  const sources: Files = { "src/lighthouse.ts": "export const reviewed = 1;\n" };
  return { ...sources, ...policyFiles(sources, [{ path: "src/lighthouse.ts", notes: [["2027-01-01", "Read the fixture."]] }]) };
}
