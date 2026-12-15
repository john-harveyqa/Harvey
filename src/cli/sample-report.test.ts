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

/** Runs the CLI once with `args`; `edit` rewrites the text of any file the CLI reads, to plant drift. */
async function run(args: string[], edit?: (path: string, text: string) => string): Promise<{ code: number; out: string; err: string }> {
  vi.resetModules();
  if (edit) {
    vi.doMock("node:fs", async (importOriginal) => {
      const fs = await importOriginal<typeof import("node:fs")>();
      const readFileSync = ((path: string, options?: unknown) => {
        const read = fs.readFileSync(path, options as never) as string | Buffer;
        return typeof read === "string" ? edit(String(path), read) : read;
      }) as typeof fs.readFileSync;
      return { ...fs, readFileSync, default: { ...fs, readFileSync } };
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

  it("refuses an unknown command with its usage instead of doing nothing", async () => {
    const result = await run(["regenerate"]);
    expect(result.code).toBe(1);
    expect(result.err).toContain("usage: sample-report.ts capture <engagement.json> | generate | pdf <report.pdf> | check");
  });
});
