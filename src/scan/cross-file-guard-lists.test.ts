import { describe, expect, it } from "vitest";
import { crossFileMutatedGuardLists, type GuardListSource } from "./cross-file-guard-lists.js";

const LIST = { path: "src/types.ts", text: 'export const FIELD_TYPES = new Set(["text", "email"]);\n' };
const importer = (text: string, path = "src/plugin.ts"): GuardListSource => ({ path, text });
const affected = (files: GuardListSource[]): [string, string[]][] => [...crossFileMutatedGuardLists(files)];

describe("crossFileMutatedGuardLists (GitLab #1678)", () => {
  it("names an exported list that an importing file widens, once per exporter", () => {
    expect(affected([LIST, importer('import { FIELD_TYPES } from "./types";\nFIELD_TYPES.add("image");\n')])).toEqual([["src/types.ts", ["FIELD_TYPES"]]]);
  });

  it.each([
    ["push on an array export", 'export const KINDS = ["a"];\n', 'import { KINDS } from "./types";\nKINDS.push("image");\n', "KINDS"],
    ["unshift", 'export const KINDS = ["a"];\n', 'import { KINDS } from "./types";\nKINDS.unshift("image");\n', "KINDS"],
    ["splice", 'export const KINDS = ["a"];\n', 'import { KINDS } from "./types";\nKINDS.splice(0, 0, "image");\n', "KINDS"],
    ["fill", 'export const KINDS = ["a"];\n', 'import { KINDS } from "./types";\nKINDS.fill("image");\n', "KINDS"],
    ["index assignment", 'export const KINDS = ["a"];\n', 'import { KINDS } from "./types";\nKINDS[1] = "image";\n', "KINDS"],
    ["Object.assign", 'export const KINDS = ["a"];\n', 'import { KINDS } from "./types";\nObject.assign(KINDS, ["image"]);\n', "KINDS"],
    ["optional chaining", 'export const KINDS = new Set(["a"]);\n', 'import { KINDS } from "./types";\nKINDS?.add("image");\n', "KINDS"],
    ["non-null assertion", 'export const KINDS = new Set(["a"]);\n', 'import { KINDS } from "./types";\nKINDS!.add("image");\n', "KINDS"],
    ["import alias", 'export const KINDS = new Set(["a"]);\n', 'import { KINDS as K } from "./types";\nK.add("image");\n', "KINDS"],
    ["namespace import", 'export const KINDS = new Set(["a"]);\n', 'import * as t from "./types";\nt.KINDS.add("image");\n', "KINDS"],
    ["typed export", 'export const KINDS: Set<string> = new Set(["a"]);\n', 'import { KINDS } from "./types";\nKINDS.add("image");\n', "KINDS"],
    ["extension in the specifier", 'export const KINDS = ["a"];\n', 'import { KINDS } from "./types.js";\nKINDS.push("image");\n', "KINDS"],
    ["path alias naming the exporter", 'export const KINDS = ["a"];\n', 'import { KINDS } from "@/types";\nKINDS.push("image");\n', "KINDS"],
  ])("reads %s", (_label, exporterText, importerText, name) => {
    expect(affected([{ path: "src/types.ts", text: exporterText }, importer(importerText)])).toEqual([["src/types.ts", [name]]]);
  });

  it.each([
    ["an importer that only reads the list", 'import { FIELD_TYPES } from "./types";\nexport const ok = (t: string) => FIELD_TYPES.has(t);\n'],
    ["a mutation inside a comment", 'import { FIELD_TYPES } from "./types";\n// FIELD_TYPES.add("image");\n/* FIELD_TYPES.push("x") */\n'],
    ["a same-named list from another module", 'import { FIELD_TYPES } from "./other";\nFIELD_TYPES.add("image");\n'],
    ["a local list with the same name", 'const FIELD_TYPES = new Set();\nFIELD_TYPES.add("image");\n'],
    ["a mutation of a different imported name", 'import { OTHER } from "./types";\nOTHER.add("image");\n'],
    ["a narrowing call", 'import { FIELD_TYPES } from "./types";\nFIELD_TYPES.delete("text");\nFIELD_TYPES.clear();\n'],
    ["a comparison that is not an index assignment", 'import { FIELD_TYPES } from "./types";\nif (FIELD_TYPES[0] == "x") {}\n'],
  ])("stays silent for %s", (_label, importerText) => {
    expect(affected([LIST, importer(importerText)])).toEqual([]);
  });

  it("does not count a file mutating its own export, and ignores exports that are not literal lists", () => {
    expect(affected([{ path: "src/types.ts", text: `${LIST.text}FIELD_TYPES.add("image");\n` }])).toEqual([]);
    expect(affected([
      { path: "src/types.ts", text: "export const FIELD_TYPES = buildTypes();\nexport const FROZEN = Object.freeze([\"a\"]);\n" },
      importer('import { FIELD_TYPES, FROZEN } from "./types";\nFIELD_TYPES.add("image");\nFROZEN.push("x");\n'),
    ])).toEqual([]);
  });

  it("resolves a relative specifier against the importer's directory", () => {
    const deep = { path: "src/a/types.ts", text: LIST.text };
    expect(affected([deep, importer('import { FIELD_TYPES } from "../a/types";\nFIELD_TYPES.add("image");\n', "src/b/plugin.ts")])).toEqual([["src/a/types.ts", ["FIELD_TYPES"]]]);
    expect(affected([deep, importer('import { FIELD_TYPES } from "./types";\nFIELD_TYPES.add("image");\n', "src/b/plugin.ts")])).toEqual([]);
  });

  it("resolves an index module", () => {
    const barrel = { path: "src/types/index.ts", text: LIST.text };
    expect(affected([barrel, importer('import { FIELD_TYPES } from "./types";\nFIELD_TYPES.add("image");\n')])).toEqual([["src/types/index.ts", ["FIELD_TYPES"]]]);
  });
});
