import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { rewriteCapturedOutputPaths } from "./captured-output-paths.js";

const captureDir = "/capture";
const outputFlags = ["--out", "--findings-out"];

function rewrite(argv: readonly string[], invocation = 3): { actual: string[]; recorded: [string, string][] } {
  const recorded: [string, string][] = [];
  const actual = rewriteCapturedOutputPaths(argv, "/work", { captureDir, outputFlags, invocation, record: (a, b) => recorded.push([a, b]) });
  return { actual, recorded };
}

// Deterministic LCG so a failure replays from its seed.
function tokens(seed: number, length: number): string[] {
  const pool = ["src/cli/quick-scan.ts", "--out", "--out=/capture/a.json", "--findings-out", "/capture/f.json", "/elsewhere/x.json", "--json", "relative.json", "--", "-e", ""];
  let state = seed;
  return Array.from({ length }, () => {
    state = (state * 1103515245 + 12345) % 2 ** 31;
    return pool[state % pool.length]!;
  });
}

describe("rewriteCapturedOutputPaths (GitLab #1367 entrypoint contract)", () => {
  it("rewrites exact and inline output-flag values inside the capture directory", () => {
    const { actual, recorded } = rewrite(["src/cli/quick-scan.ts", "--out", "/capture/report.json", "--findings-out=/capture/f.json", "--json"]);
    expect(actual).toEqual(["src/cli/quick-scan.ts", "--out", "/capture/report.invocation-3.json", "--findings-out=/capture/f.invocation-3.json", "--json"]);
    expect(recorded).toEqual([["/capture/report.json", "/capture/report.invocation-3.json"], ["/capture/f.json", "/capture/f.invocation-3.json"]]);
  });

  it("leaves paths outside the capture directory, unknown flags and the input array untouched", () => {
    const argv = Object.freeze(["src/cli/quick-scan.ts", "--out", join("/elsewhere", "r.json"), "--sarif-out", "/capture/s.json"]);
    expect(rewrite(argv).actual).toEqual([...argv]);
  });

  it("changes only output-flag value operands for every seeded argv", () => {
    for (let seed = 1; seed <= 400; seed += 1) {
      const argv = tokens(seed, 1 + (seed % 7));
      const { actual } = rewrite(argv);
      expect(actual, `seed ${seed}`).toHaveLength(argv.length);
      for (let index = 0; index < argv.length; index += 1) {
        if (actual[index] === argv[index]) continue;
        const inlineFlag = outputFlags.some((flag) => argv[index]!.startsWith(`${flag}=`));
        const followsExactFlag = index > 0 && outputFlags.includes(argv[index - 1]!);
        expect(inlineFlag || followsExactFlag, `seed ${seed}: operand ${index} ${JSON.stringify(argv[index])} moved`).toBe(true);
      }
    }
  });
});
