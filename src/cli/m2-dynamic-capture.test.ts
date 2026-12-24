// GitLab #3419: the m2-dynamic-capture entry, run in-process so the coverage ratchet sees it. It lives apart from
// src/effectiveness-m2-dynamic.test.ts and imports none of the entry's module graph itself: with coverage on, a worker
// holding that graph twice outgrows its heap cap, so the graph is loaded here once.
import { existsSync, lstatSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runEntry } from "./run-entry-test-support.js";

const ROOT = resolve(import.meta.dirname, "..", "..");
const RECORDING = ["capture", "replay"].map((kind) => join(ROOT, "src/pentest/__fixtures__/m2-dynamic-capture", `vuln-seam-app.${kind}.json`));
const run = (...args: string[]) => runEntry(() => import("./m2-dynamic-capture.js"), args, () => false);

// The stand-ins keep the graph out of the refusal case, which stops before it would read any of it.
const STAND_INS: Record<string, () => object> = {
  "../effectiveness-m2-dynamic.js": () => ({ M2_DYNAMIC_CAPTURE: "never-written.json", M2_DYNAMIC_REPLAY: "never-written.replay.json", M2_DYNAMIC_RECORD_COMMAND: "record it first", M2_DYNAMIC_TARGET: "", m2ProducerRegistrations: () => [], m2TargetDigests: () => ({}), scoreM2Dynamic: () => ({}) }),
  "../effectiveness-registry.js": () => ({ effectivenessProducerBindings: () => [] }),
  "../pentest/http-capture.js": () => ({ CAPTURE_PASSES: ["verify"], HTTP_CAPTURE_SCHEMA: 1, recordingProblems: () => [] }),
  "../pentest/m2-dynamic-replay.js": () => ({ replayM2Capture: () => undefined, serializeM2Replay: () => "" }),
  "../scan/detection-metrics.js": () => ({ formatMetrics: () => "" }),
};

afterEach(() => { for (const id of Object.keys(STAND_INS)) vi.doUnmock(id); });

describe("m2-dynamic-capture CLI entry", () => {
  it("refuses to assemble from a directory that lacks a pass file", async () => {
    for (const [id, factory] of Object.entries(STAND_INS)) vi.doMock(id, factory);
    const dir = mkdtempSync(join(tmpdir(), "m2-capture-empty-"));
    try {
      const result = await run("--mode", "assemble", "--from", dir);
      expect(result.code).toBe(1);
      expect(result.err).toContain("the live run did not record that pass");
      expect(existsSync(join(ROOT, "never-written.json"))).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("finds the committed replay current in check mode and rewrites nothing", async () => {
    const before = RECORDING.map((path) => lstatSync(path).mtimeMs);
    const result = await run("--mode", "check");
    expect([result.code, result.err]).toEqual([0, ""]);
    expect(result.out).not.toContain("PROBLEM");
    expect(RECORDING.map((path) => lstatSync(path).mtimeMs)).toEqual(before);
  });
});
