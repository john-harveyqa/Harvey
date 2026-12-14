import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";

// GitLab#2915: src/investor-summary-command.ts holds the command and its own test (src/investor-summary.test.ts) runs it, but the CLI
// entry that hands it argv, the root and the two output callbacks ran in no light test, and the weekly coverage ratchet read the
// entry as a new file with three statements none executed. This runs the entry in-process, with the command replaced by a stand-in
// that reports what it was given, and process.exit turned into a throw (the pattern of src/cli/sample-report.test.ts).
const { runInvestorSummary } = vi.hoisted(() => ({ runInvestorSummary: vi.fn<(args: string[], options: { root: string; log: (line: string) => void; error: (line: string) => void }) => Promise<number>>() }));
vi.mock("../investor-summary-command.js", () => ({ runInvestorSummary }));

class Exit extends Error {
  constructor(readonly code: number) { super(`process.exit(${code})`); }
}

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const argv = process.argv;
afterEach(() => {
  process.argv = argv;
  runInvestorSummary.mockReset();
  vi.restoreAllMocks();
});

/** Runs the CLI once with `args`; the stand-in command prints `lines` through its log and error callbacks and returns `status`. */
async function run(args: string[], status: number, lines: { log?: string; error?: string } = {}): Promise<{ code: number; out: string; err: string }> {
  const out: string[] = [];
  const err: string[] = [];
  vi.spyOn(console, "log").mockImplementation((...parts: unknown[]) => { out.push(parts.join(" ")); });
  vi.spyOn(console, "error").mockImplementation((...parts: unknown[]) => { err.push(parts.join(" ")); });
  vi.spyOn(process, "exit").mockImplementation(((code?: number) => { throw new Exit(code ?? 0); }) as never);
  runInvestorSummary.mockImplementation(async (_args, options) => {
    if (lines.log !== undefined) options.log(lines.log);
    if (lines.error !== undefined) options.error(lines.error);
    return status;
  });
  process.argv = [process.execPath, "src/cli/investor-summary.ts", ...args];
  vi.resetModules();
  let code = -1;
  try {
    await import("./investor-summary.js");
  } catch (error) {
    if (!(error instanceof Exit)) throw error;
    code = error.code;
  }
  return { code, out: out.join("\n"), err: err.join("\n") };
}

describe("investor-summary CLI entry", () => {
  it("hands its arguments and the repository root to the command, and exits with the status it returns", async () => {
    const result = await run(["findings.json", "out", "--connected", "--dynamic"], 0);
    expect(runInvestorSummary).toHaveBeenCalledTimes(1);
    const [args, options] = runInvestorSummary.mock.calls[0]!;
    expect(args).toEqual(["findings.json", "out", "--connected", "--dynamic"]);
    expect(options.root).toBe(REPO_ROOT);
    expect(result.code).toBe(0);
  });

  it("sends the command's log lines to stdout and its error lines to stderr, and exits 1 when it refuses", async () => {
    const result = await run(["findings.json", "--html-only"], 1, { log: "wrote out/investor-summary.html", error: "REFUSED: no summary was written" });
    expect(result.out).toBe("wrote out/investor-summary.html");
    expect(result.err).toBe("REFUSED: no summary was written");
    expect(result.code).toBe(1);
  });
});
