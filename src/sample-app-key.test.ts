// GitLab #2986: the Tideboard answer key is held to the code's own registries and to the app's own source.
//
//   1. a `file:line` the key names exists and the line is inside the file;
//   2. every kind Harvey can produce sits in one of the key's tables (none is unkeyed);
//   3. a source file whose comment declares a plant maps to a row of the key;
//   4. no route file fetches a literal host or fetches outside a try block;
//   5. the generated tables are what the generator writes from the recorded run and the registries.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { runEntry } from "./cli/run-entry-test-support.js";
import { readEntriesSafe } from "./fs-walk.js";
import { RECORDED_ADVISOR_EVIDENCE } from "./perf-scan.js";
import {
  KEY_BEGIN,
  KEY_END,
  KIND_OWNERS,
  type KeyConfig,
  type ProducedKinds,
  classifyKinds,
  fileLineReferences,
  appPlaces,
  locationInApp,
  producedFromFindings,
  registryKinds,
  renderKeyTables,
  unmatchedRows,
} from "./sample-app-kinds.js";

const ROOT = join(import.meta.dirname, "..");
const APP = join(ROOT, "targets/sample-app");
const KEY = readFileSync(join(APP, "ANSWER-KEY.md"), "utf8");
const CONFIG = JSON.parse(readFileSync(join(APP, "answer-key.config.json"), "utf8")) as KeyConfig;
const PRODUCED = JSON.parse(readFileSync(join(APP, "answer-key.produced.json"), "utf8")) as ProducedKinds;
const REGISTRY = registryKinds(ROOT);

function appFiles(dir: string, out: string[] = []): string[] {
  for (const { path, isDirectory } of readEntriesSafe(dir).entries) {
    if (/\/(node_modules|\.next|\.temp|\.branches|snippets)$/.test(path)) continue;
    if (isDirectory) appFiles(path, out);
    else out.push(path);
  }
  return out;
}

describe("the sample app's answer key", () => {
  it("names only files and lines that exist", () => {
    const refs = fileLineReferences(KEY);
    expect(refs.length).toBeGreaterThan(50);
    const bad = refs.filter(({ file, line }) => {
      const path = [join(APP, file), join(ROOT, file)].find((p) => existsSync(p));
      return path === undefined || line < 1 || line > readFileSync(path, "utf8").split("\n").length;
    });
    expect(bad).toEqual([]);
  });

  it("puts every kind Harvey can produce in one of its tables", () => {
    const rows = classifyKinds(REGISTRY, PRODUCED, CONFIG);
    expect(rows.length).toBeGreaterThan(400);
    expect(rows.filter((r) => r.table === "unkeyed").map((r) => `${r.module} ${r.kind}`)).toEqual([]);
  });

  it("lists as planted-not-produced only kinds the recorded run did not produce", () => {
    const produced = new Set(PRODUCED.rows.map((r) => r.kind));
    expect(CONFIG.plantedNotProduced.filter((p) => produced.has(p.kind)).map((p) => p.kind)).toEqual([]);
  });

  it("points every produced row at a file of the app, and explains every finding label no registry kind holds", () => {
    const isAppPlace = appPlaces(APP);
    const stray = PRODUCED.rows.filter((r) => r.locations.length === 0 || r.locations.some((l) => !locationInApp(l, isAppPlace)));
    expect(stray.map((r) => r.kind)).toEqual([]);
    expect(PRODUCED.unlocated.filter((r) => r.locations.some((l) => locationInApp(l, isAppPlace))).map((r) => r.kind), "a repository-level row that names a place of the app").toEqual([]);
    expect(unmatchedRows(PRODUCED, CONFIG).filter((u) => u.reason === "").map((u) => u.taxonomy)).toEqual([]);
  });

  it("keeps a row for every source file whose comment declares a plant", () => {
    const declared = appFiles(APP)
      .filter((p) => /\.(ts|tsx|js|jsx|mjs|sql|toml)$/.test(p))
      .filter((p) => /^\s*(?:\/\/|--|#|\*|\/\*)[^\n]*\bPLANT(?:ED BUG)?\b/m.test(readFileSync(p, "utf8")))
      .map((p) => p.slice(APP.length + 1));
    expect(declared.length).toBeGreaterThan(20);
    expect(declared.filter((file) => !KEY.includes(file))).toEqual([]);
  });

  it("keeps every outbound call in a route file answerable without the network", () => {
    const routeFiles = appFiles(APP)
      .map((p) => p.slice(APP.length + 1))
      .filter((f) => /^(app\/.*\/(route|page)\.(ts|tsx|js)|pages\/.*\.(ts|tsx|js)|middleware\.ts)$/.test(f) && !f.startsWith("pages/_"));
    expect(routeFiles.length).toBeGreaterThan(40);
    const bad = routeFiles.filter((f) => {
      const text = readFileSync(join(APP, f), "utf8");
      if (!/\bfetch\(/.test(text)) return false;
      return /\bfetch\(\s*[`"']https?:\/\//.test(text) || !/\btry\s*\{[\s\S]*\bfetch\([\s\S]*\}\s*catch/.test(text);
    });
    expect(bad).toEqual([]);
  });

  it("holds generated tables equal to what the generator writes", () => {
    const begin = KEY.indexOf(KEY_BEGIN);
    const end = KEY.indexOf(KEY_END);
    expect(begin).toBeGreaterThan(0);
    expect(end).toBeGreaterThan(begin);
    const rows = classifyKinds(REGISTRY, PRODUCED, CONFIG);
    expect(KEY.slice(begin + KEY_BEGIN.length + 1, end - 1)).toBe(renderKeyTables(rows, PRODUCED.measuredOn, unmatchedRows(PRODUCED, CONFIG)));
  });

  it("leaves a kind in no table unkeyed and rejects a line past the end of its file", () => {
    const rows = classifyKinds(new Map([["M1", new Set(["tax:A kind nothing keys"])]]), { measuredOn: "2026-01-01", rows: [], unlocated: [], unmatched: [] }, { liveOrPaid: [], plantedNotProduced: [], notPlanted: [], unregistered: [] });
    expect(rows).toEqual([{ module: "M1", kind: "tax:A kind nothing keys", table: "unkeyed", where: [], reason: "" }]);
    expect(fileLineReferences("see `lib/a.ts:9999` and nothing else")).toEqual([{ file: "lib/a.ts", line: 9999 }]);
  });
});

describe("the kind matcher", () => {
  const labels = new Map<string, string>();
  const inApp = (place: string): boolean => place.startsWith("lib/") || place === "package-lock.json";
  const registry = new Map([["M1", new Set(["tax:Known-vulnerable dependency", "tax:Known-vulnerable dependency — coverage not assessed", "tax:Install lifecycle script", "tax:Install lifecycle script (dependency)", "tax:Excessive data exposure: ${shape}*"])]]) as Parameters<typeof producedFromFindings>[0];
  const finding = (taxonomy: string | undefined, location = "lib/a.ts:3") => ({ ...(taxonomy === undefined ? {} : { taxonomy }), location });
  const kinds = (findings: ReturnType<typeof finding>[]) => producedFromFindings(registry, findings, "2026-01-01", labels, inApp).rows.map((r) => r.kind);

  it("matches the kind's own identity and no sibling that shares its prefix", () => {
    expect(kinds([finding("M1 — Known-vulnerable dependency")])).toEqual(["M1|tax:Known-vulnerable dependency"]);
    expect(kinds([finding("M1 — Known-vulnerable dependency — coverage not assessed")])).toEqual(["M1|tax:Known-vulnerable dependency — coverage not assessed"]);
    expect(kinds([finding("Install lifecycle script (dependency)")])).toEqual(["M1|tax:Install lifecycle script (dependency)"]);
  });

  it("matches the same kinds whatever the order or number of findings in one run", () => {
    const all = [finding("Known-vulnerable dependency"), finding("Install lifecycle script"), finding("Known-vulnerable dependency — coverage not assessed")];
    const expected = ["M1|tax:Install lifecycle script", "M1|tax:Known-vulnerable dependency", "M1|tax:Known-vulnerable dependency — coverage not assessed"];
    expect(kinds(all).sort()).toEqual(expected);
    expect(kinds([...all].reverse()).sort()).toEqual(expected);
    expect(kinds([all[1]!, all[0]!, all[0]!]).sort()).toEqual(["M1|tax:Install lifecycle script", "M1|tax:Known-vulnerable dependency"]);
  });

  it("states where each row of a shared label came from, read from the rows themselves", () => {
    const recorded = { taxonomy: "auth_rls_initplan", location: "x", evidence: `${RECORDED_ADVISOR_EVIDENCE}: auth_rls_initplan.` };
    const live = { taxonomy: "auth_rls_initplan", location: "y", evidence: "Supabase performance advisor: auth_rls_initplan." };
    const config: KeyConfig = { liveOrPaid: [], plantedNotProduced: [], notPlanted: [], unregistered: [{ match: ["auth_rls_initplan"], reason: "A lint label." }] };
    for (const order of [[recorded, live, live], [live, recorded, live], [live, live, recorded]]) {
      const produced = producedFromFindings(registry, order, "2026-01-01", labels, inApp);
      expect(produced.unmatched).toEqual([{ taxonomy: "auth_rls_initplan", count: 3, recorded: 1 }]);
      expect(unmatchedRows(produced, config)[0]!.reason).toContain("1 of 3 come from the recorded advisor input");
      expect(unmatchedRows(produced, config)[0]!.reason).toContain("the other 2 are written from the live local stack");
    }
    // A label no row of which was recorded says nothing about it.
    expect(unmatchedRows(producedFromFindings(registry, [live], "2026-01-01", labels, inApp), config)[0]!.reason).toBe("A lint label.");
    // The committed key says it per row, and not that all three came from the file.
    expect(KEY).toMatch(/\| auth_rls_initplan \| 3 \|.*1 of 3 come from the recorded advisor input/);
  });

  it("matches nothing for a finding with no taxonomy, and lists it as unmatched", () => {
    expect(kinds([finding(undefined), finding("")])).toEqual([]);
    expect(producedFromFindings(registry, [finding(undefined), finding(undefined)], "2026-01-01", labels, inApp).unmatched).toEqual([{ taxonomy: "", count: 2 }]);
    expect(producedFromFindings(registry, [finding("Something no kind holds"), finding("Known-vulnerable dependency")], "2026-01-01", labels, inApp).unmatched).toEqual([{ taxonomy: "Something no kind holds", count: 1 }]);
  });

  it("matches a template or wildcard kind whole, not by its leading text", () => {
    expect(kinds([finding("Excessive data exposure: res.json(user)")])).toEqual(["M1|tax:Excessive data exposure: ${shape}*"]);
    expect(kinds([finding("Excessive data exposure")])).toEqual([]);
    expect(kinds([finding("Excessive data exposure: ")])).toEqual([]);
  });

  it("does not call a kind produced when its findings sit on no file of the app", () => {
    const run = producedFromFindings(registry, [finding("Known-vulnerable dependency", "(repo-wide)")], "2026-01-01", labels, inApp);
    expect(run.rows).toEqual([]);
    expect(run.unlocated).toEqual([{ kind: "M1|tax:Known-vulnerable dependency", locations: ["(repo-wide)"] }]);
    expect(locationInApp("package-lock.json (glob@7.2.3)", inApp)).toBe(true);
    expect(locationInApp("lib/a.ts:12-14", inApp)).toBe(true);
    expect(locationInApp("lib/a.ts <> lib/b.ts", inApp)).toBe(true);
    expect(locationInApp("lib/a.ts <> elsewhere/b.ts", inApp)).toBe(false);
    expect(locationInApp("(repository-wide)", inApp)).toBe(false);
  });
});

describe("the kind registry", () => {
  it("copies the owning-file map of the detector census", () => {
    const census = readFileSync(join(ROOT, "src/cli/detector-census.ts"), "utf8");
    const block = /const OWNERS: Record<string, string> = \{([\s\S]*?)\n\};/.exec(census)?.[1] ?? "";
    const owners = Object.fromEntries([...block.matchAll(/^\s*"([^"]+)":\s*"(M\d+)"/gm)].map((m) => [m[1], m[2]]));
    expect(KIND_OWNERS).toEqual(owners);
  });
});

describe("sample-app-key CLI entry", () => {
  const run = (...args: string[]) => runEntry(() => import("./cli/sample-app-key.js"), args);

  it("passes --check on the committed key, and exits 2 on findings with no measurement date", async () => {
    const current = await run("--check");
    expect([current.code, current.err]).toEqual([0, ""]);
    expect(current.out).toContain("registry kinds");
    const undated = await run("--findings", join(APP, "answer-key.produced.json"));
    expect([undated.code, undated.err]).toEqual([2, "--measured-on <YYYY-MM-DD> is required with --findings"]);
  });

  it("fails --check when the registries hold a kind no table of the key accounts for", async () => {
    vi.doMock("./sample-app-kinds.js", async (original) => {
      const real = await original<typeof import("./sample-app-kinds.js")>();
      return { ...real, registryKinds: (root: string) => new Map([...real.registryKinds(root)].map(([module, kinds]) => [module, new Set([...kinds, "planted-unkeyed-kind"])])) };
    });
    try {
      const result = await run("--check");
      expect(result.code).toBe(1);
      expect(result.err).toContain("planted-unkeyed-kind");
    } finally {
      vi.doUnmock("./sample-app-kinds.js");
    }
  });
});
