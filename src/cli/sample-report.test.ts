import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

// GitLab #1916: src/sample-report.test.ts holds the library, but the CLI that enforces it (`check`, the
// drift gate the header names) ran in no test, and the weekly coverage ratchet read it as never
// executed. It runs here in-process, with process.exit turned into a throw.
class Exit extends Error {
  constructor(readonly code: number) { super(`process.exit(${code})`); }
}

const argv = process.argv;
afterEach(() => {
  process.argv = argv;
  vi.restoreAllMocks();
  vi.doUnmock("node:fs");
});

/**
 * Runs the CLI once with `args`; `edit` rewrites the text of any file the CLI reads, to plant drift, and `writes`, when given, receives the path of
 * every file the CLI would write, which is then not written.
 */
async function run(args: string[], edit?: (path: string, text: string) => string, writes?: string[]): Promise<{ code: number; out: string; err: string }> {
  vi.resetModules();
  if (edit || writes) {
    vi.doMock("node:fs", async (importOriginal) => {
      const fs = await importOriginal<typeof import("node:fs")>();
      const readFileSync = ((path: string, options?: unknown) => {
        const read = fs.readFileSync(path, options as never) as string | Buffer;
        return typeof read === "string" && edit ? edit(String(path), read) : read;
      }) as typeof fs.readFileSync;
      const writeFileSync = (writes ? (path: unknown) => { writes.push(String(path)); } : fs.writeFileSync) as typeof fs.writeFileSync;
      return { ...fs, readFileSync, writeFileSync, default: { ...fs, readFileSync, writeFileSync } };
    });
  }
  const out: string[] = [];
  const err: string[] = [];
  vi.spyOn(console, "log").mockImplementation((...parts: unknown[]) => { out.push(parts.join(" ")); });
  vi.spyOn(console, "error").mockImplementation((...parts: unknown[]) => { err.push(parts.join(" ")); });
  vi.spyOn(process, "exit").mockImplementation(((code?: number) => { throw new Exit(code ?? 0); }) as never);
  process.argv = [process.execPath, "src/cli/sample-report.ts", ...args];
  let code = 0;
  try {
    await import("./sample-report.js");
  } catch (error) {
    if (!(error instanceof Exit)) throw error;
    code = error.code;
  }
  return { code, out: out.join("\n"), err: err.join("\n") };
}

describe("sample-report CLI", () => {
  it("check passes on the committed sample and says what it checked", async () => {
    const result = await run(["check"]);
    expect(result.err).toBe("");
    expect(result.code).toBe(0);
    expect(result.out).toMatch(/^sample report in sync: \d+ findings \(one per kind, of \d+ kinds\), \d+-page PDF [0-9a-f]{12}$/);
  });

  it("check exits 1 naming the committed document a hand edit made drift", async () => {
    const result = await run(["check"], (path, text) => (path.endsWith("report-template/sample-findings.json") ? text.replace(/}\s*$/, ', "edited": true }\n') : text));
    expect(result.code).toBe(1);
    expect(result.err).toContain("report-template/sample-findings.json is not what the manifest and capture generate");
    expect(result.err).toContain("DRIFT: regenerate with");
  });

  // GitLab#3118 round 1 (168-R1-1, 168-S1-1): a measured readiness block or built bundle is published only from a capture that records the declared root.
  const measured = (over: Record<string, unknown>) => (path: string, text: string) => (path.endsWith("report-template/sample-capture.json") ? JSON.stringify({ ...JSON.parse(text), ...over }) : text);

  it("capture refuses an audited copy outside the declared neutral root, and writes nothing", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sample-capture-cli-"));
    try {
      const engagement = join(dir, "engagement.json");
      writeFileSync(engagement, "{}\n");
      mkdirSync(join(dir, "audited"));
      const writes: string[] = [];
      const result = await run(["capture", engagement, join(dir, "audited")], undefined, writes);
      expect(result.code).toBe(1);
      expect(result.err).toContain("the manifest declares the neutral root /harvey-sample/ and the audited copy is not under it");
      expect(result.err).toContain("REFUSED: the capture is taken under the manifest's neutral root; nothing was written.");
      expect(writes).toEqual([]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  for (const command of [["generate"], ["pdf", "stale.pdf"], ["check"]]) {
    it(`${command[0]} refuses a capture holding an available readiness block or an assessed bundle that records no neutral root, or another one, and writes nothing`, async () => {
      for (const [over, refusal] of [
        [{ readiness: { state: "available" } }, "capture: the run's Audit Readiness block is available, and the capture does not record the neutral root /harvey-sample/"],
        [{ builtBundle: { delivery: { availability: "available", populations: { candidateOccurrences: [] } } } }, "capture: the run's built-bundle evidence is assessed, and the capture does not record the neutral root /harvey-sample/"],
        [{ readiness: { state: "available" }, neutralRoot: "/other-root/" }, "capture: it was taken under the neutral root /other-root/"],
      ] as const) {
        const writes: string[] = [];
        const result = await run(command, measured(over), writes);
        expect(result.code, refusal).toBe(1);
        expect(result.err, refusal).toContain(refusal);
        expect(result.err, refusal).toContain("REFUSED: the sample is not bound to the synthetic target as it stands; nothing was written.");
        expect(writes, refusal).toEqual([]);
      }
    });
  }

  it("refuses an unknown command with its usage instead of doing nothing", async () => {
    const result = await run(["regenerate"]);
    expect(result.code).toBe(1);
    expect(result.err).toContain("usage: sample-report.ts capture <engagement.json> | generate | pdf <report.pdf> | check");
  });
});
