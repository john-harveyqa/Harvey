// GitLab #2510 (item 1): a process the client's code left running can swap a subfolder of the run folder for a link while
// Harvey writes there. Each row puts the swap before one filesystem step of replaceChildFile (and the swap back before a
// later one), and every pair of steps is tried, so no window between a check and a write is left to timing.
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { readNamesSafe } from "./fs-walk.js";
import { recordRunFolder, replaceChildFile } from "./mutation-sandbox.js";

// Called before each filesystem step while a write is watched; the swap itself uses the real functions and is not counted.
const steps = vi.hoisted(() => ({ before: undefined as (() => void) | undefined }));

vi.mock("node:fs", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:fs")>();
  const watched = <F extends (...args: never[]) => unknown>(call: F): F => ((...args: Parameters<F>) => { steps.before?.(); return call(...args); }) as F;
  const mocked = {
    ...real,
    lstatSync: watched(real.lstatSync as never), writeFileSync: watched(real.writeFileSync as never), renameSync: watched(real.renameSync as never), rmSync: watched(real.rmSync as never),
    realpathSync: Object.assign((...args: Parameters<typeof real.realpathSync>) => real.realpathSync(...args), { native: watched(real.realpathSync.native as never) }),
  };
  return { ...mocked, default: mocked };
});

const dirs: string[] = [];
const enter = process.chdir.bind(process);
beforeEach(() => { vi.spyOn(process, "chdir").mockImplementation((to) => { steps.before?.(); enter(to); }); });
afterEach(() => {
  steps.before = undefined;
  vi.restoreAllMocks();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** One write of run/src/add.ts, with run/src a link to `outside` from before step `swapAt` until before step `backAt`. */
function writeWhileSwapped(swapAt: number, backAt: number): { steps: number; outside: Record<string, string>; written: string | undefined } {
  const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-swap-")));
  dirs.push(base);
  const [run, outside] = [join(base, "run"), join(base, "outside")];
  const [src, moved] = [join(run, "src"), join(run, "moved")];
  mkdirSync(src, { recursive: true });
  mkdirSync(outside);
  writeFileSync(join(outside, "add.ts"), "OUTSIDE-2510");
  recordRunFolder(run);
  let step = 0;
  const quietly = (act: () => void): void => { const hook = steps.before; steps.before = undefined; try { act(); } finally { steps.before = hook; } };
  steps.before = () => {
    if (step === swapAt) quietly(() => { renameSync(src, moved); symlinkSync(outside, src); });
    if (step === backAt) quietly(() => { unlinkSync(src); renameSync(moved, src); });
    step += 1;
  };
  try {
    replaceChildFile(run, join(src, "add.ts"), "CLIENT-CHOSEN");
  } catch {
    // A refusal, or a step that fails, is a fine answer to a swap; what counts is what is outside afterwards.
  } finally {
    steps.before = undefined;
  }
  const inside = [src, moved].map((dir) => { try { return readFileSync(join(dir, "add.ts"), "utf8"); } catch { return undefined; } });
  return { steps: step, outside: Object.fromEntries(readNamesSafe(outside).map((name) => [name, readFileSync(join(outside, name), "utf8")])), written: inside.find((text) => text === "CLIENT-CHOSEN") };
}

describe("replaceChildFile while a leftover process swaps the folder it writes in (GitLab #2510)", () => {
  it("writes nothing outside the run folder, whichever step the swap and the swap back fall before", () => {
    const from = process.cwd();
    const calm = writeWhileSwapped(-1, -1);
    expect(calm.written, "with no swap the file is written").toBe("CLIENT-CHOSEN");
    expect(calm.steps, "the steps are watched").toBeGreaterThanOrEqual(5);
    const escaped: string[] = [];
    let writtenThroughSwap = 0;
    for (let swapAt = 0; swapAt < calm.steps; swapAt++) {
      for (let backAt = swapAt + 1; backAt <= calm.steps; backAt++) {
        const { outside, written } = writeWhileSwapped(swapAt, backAt);
        if (Object.keys(outside).length !== 1 || outside["add.ts"] !== "OUTSIDE-2510") escaped.push(`swap before step ${swapAt}, back before step ${backAt}: ${JSON.stringify(outside)}`);
        if (written !== undefined) writtenThroughSwap += 1;
      }
    }
    expect(escaped).toEqual([]);
    expect(writtenThroughSwap, "a swap after Harvey is in the folder does not stop the write").toBeGreaterThan(0);
    expect(process.cwd(), "the working folder is restored on every path").toBe(from);
  });
});
