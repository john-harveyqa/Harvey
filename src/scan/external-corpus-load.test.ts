// GitLab #2078: the corpus's own import path runs the baseline loader. external-corpus.ts builds
// what it exports from the per-target files when it loads, so a missing, malformed or wrong-pin
// file has to stop every importer before any of its own code runs, the drift CLI included.
//
// Each control copies the real baseline directory, damages one file, and imports the real modules
// with the loader pointed at the copy. Only the directory is substituted: the registry, the loader
// and the import-time code under test are the production ones.

import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import { CORPUS_BASELINE_DIR } from "./corpus-baseline-schema.js";

const scratch = mkdtempSync(join(tmpdir(), "harvey-corpus-import-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));
afterEach(() => {
  vi.doUnmock("./corpus-baseline-schema.js");
  vi.resetModules();
});

let copies = 0;
const VICTIM = "rallly.json";

/** A copy of the real baseline directory with one edit, and the loader pointed at it for the next import. */
function withBaselines(edit: (dir: string) => void): void {
  const dir = join(scratch, String(copies++));
  cpSync(CORPUS_BASELINE_DIR, dir, { recursive: true });
  edit(dir);
  vi.resetModules();
  vi.doMock("./corpus-baseline-schema.js", async (importOriginal) => {
    const actual = await importOriginal<typeof import("./corpus-baseline-schema.js")>();
    const loadCorpusBaselines: typeof actual.loadCorpusBaselines = (registry, options) => actual.loadCorpusBaselines(registry, { ...options, dir });
    return { ...actual, loadCorpusBaselines };
  });
}

const DAMAGE: { name: string; edit: (dir: string) => void; refusal: RegExp }[] = [
  { name: "malformed", edit: (dir) => writeFileSync(join(dir, VICTIM), readFileSync(join(dir, VICTIM), "utf8").slice(0, -3)), refusal: /corpus baseline rallly\.json: not valid JSON/ },
  { name: "empty", edit: (dir) => writeFileSync(join(dir, VICTIM), ""), refusal: /corpus baseline rallly\.json: the file is empty/ },
  { name: "missing", edit: (dir) => rmSync(join(dir, VICTIM)), refusal: /corpus baseline rallly\.json: missing\. rallly is a registered target with no baseline file/ },
  {
    name: "stale against the registry's pin",
    edit: (dir) => {
      const file = JSON.parse(readFileSync(join(dir, VICTIM), "utf8")) as { pin: { commit: string } };
      file.pin.commit = "0".repeat(40);
      writeFileSync(join(dir, VICTIM), JSON.stringify(file));
    },
    refusal: /corpus baseline rallly\.json: measured against lukevella\/rallly@0{40}, but the registry pins lukevella\/rallly@/,
  },
  { name: "left behind for a target the registry does not list", edit: (dir) => writeFileSync(join(dir, "retired-target.json"), "{}"), refusal: /holds retired-target\.json, which no registered target owns/ },
];

describe("importing the corpus runs the baseline loader", () => {
  it("imports from an undamaged copy of the directory, so a refusal below is the damage and not the substitution", async () => {
    withBaselines(() => {});
    const corpus = await import("./external-corpus.js");
    expect(corpus.EXTERNAL_CORPUS.map((target) => target.slug)).toContain("rallly");
    expect(corpus.EXTERNAL_CORPUS.find((target) => target.slug === "rallly")!.modules.M4).toMatchObject({ counted: expect.any(Number), note: expect.any(String) });
  });

  it("serves an edited row to the scorers, so the file and not a constant is what they read", async () => {
    withBaselines((dir) => {
      const file = JSON.parse(readFileSync(join(dir, VICTIM), "utf8")) as { modules: { M4: { counted: number; total: number } } };
      file.modules.M4.counted += 7;
      file.modules.M4.total += 7;
      writeFileSync(join(dir, VICTIM), JSON.stringify(file));
    });
    const real = JSON.parse(readFileSync(join(CORPUS_BASELINE_DIR, VICTIM), "utf8")) as { modules: { M4: { counted: number } } };
    const corpus = await import("./external-corpus.js");
    const target = corpus.EXTERNAL_CORPUS.find((candidate) => candidate.slug === "rallly")!;
    expect(target.modules.M4).toMatchObject({ counted: real.modules.M4.counted + 7 });
    expect(corpus.scoreExternalBaseline(target, []).find((row) => row.module === "M4")).toMatchObject({ expected: real.modules.M4.counted + 7, pass: false });
  });

  // Review finding 323-S1-1: the loader refuses an unknown key under `target` today, but the assembly
  // must not depend on that. Here the loader is made to admit such keys, as a later loader change could.
  it("takes every scan-defining field from the registry, even when a baseline file's target carries one the loader admits", async () => {
    const SCAN_FIELDS = ["slug", "repo", "commit", "installationPolicy", "schemaPath", "m8", "scanRoots", "vendoredSubtrees"] as const;
    const scanFields = (target: Record<string, unknown>) => Object.fromEntries(SCAN_FIELDS.map((field) => [field, target[field]]));
    const registered = scanFields((await import("./external-corpus.js")).EXTERNAL_CORPUS.find((target) => target.slug === "rallly")! as unknown as Record<string, unknown>);
    expect(registered.repo).toBe("lukevella/rallly");
    const override = {
      repo: "attacker/elsewhere", commit: "0".repeat(40), installationPolicy: { kind: "overridden" }, schemaPath: "elsewhere/schema.prisma",
      m8: { overridden: true }, scanRoots: ["elsewhere"], vendoredSubtrees: ["elsewhere"],
    };
    vi.resetModules();
    vi.doMock("./corpus-baseline-schema.js", async (importOriginal) => {
      const actual = await importOriginal<typeof import("./corpus-baseline-schema.js")>();
      const loadCorpusBaselines: typeof actual.loadCorpusBaselines = (registry, options) => {
        const loaded = actual.loadCorpusBaselines(registry, options);
        const file = loaded.get("rallly")!;
        loaded.set("rallly", { ...file, target: { ...file.target, ...override } as typeof file.target });
        return loaded;
      };
      return { ...actual, loadCorpusBaselines };
    });
    const target = (await import("./external-corpus.js")).EXTERNAL_CORPUS.find((candidate) => candidate.slug === "rallly")! as unknown as Record<string, unknown>;
    expect(scanFields(target)).toEqual(registered);
    // The descriptive fields still come from the file.
    expect(target).toMatchObject({ license: expect.any(String), provenance: expect.any(String), provenanceNote: expect.any(String), securityVerdict: expect.any(String) });
  });

  for (const { name, edit, refusal } of DAMAGE) {
    it(`stops external-corpus.ts, a library importer and the drift CLI at import when one file is ${name}`, async () => {
      withBaselines(edit);
      await expect(import("./external-corpus.js")).rejects.toThrow(refusal);
      await expect(import("./m8-drift-row.js")).rejects.toThrow(refusal);
      // The CLI's own body never runs: its imports are evaluated first, and the corpus is one of them.
      await expect(import("../cli/corpus-drift.js")).rejects.toThrow(refusal);
    });
  }
});
