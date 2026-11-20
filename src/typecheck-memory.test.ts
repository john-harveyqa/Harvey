import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { judgeTypecheckMemory, parseHeapLimitMegabytes, parseMemoryUsedKilobytes, type TypecheckMemoryBaseline } from "./typecheck-memory.js";

// GitLab #2053. The check must fail on a figure over the ceiling, on a missing figure, and on a
// ceiling that leaves less than 25% headroom, and pass otherwise; the CLI test drives the real exit
// codes and the repository's own recorded files.

const ROOT = join(import.meta.dirname, "..");
const SCRIPT = "node --max-old-space-size=2400 node_modules/typescript/bin/tsc --noEmit";
const baseline: TypecheckMemoryBaseline = { ceilingKilobytes: 1_800_000, measured: "test" };
const diagnostics = (kb: number): string => `Files:  2146\nMemory used:               ${kb}K\nCheck time:  9.30s\n`;

describe("typecheck memory verdict", () => {
  it("parses the figure and the limit", () => {
    expect(parseMemoryUsedKilobytes(diagnostics(1729441))).toBe(1729441);
    expect(parseMemoryUsedKilobytes("Files: 1\n")).toBeNull();
    expect(parseHeapLimitMegabytes(SCRIPT)).toBe(2400);
    expect(parseHeapLimitMegabytes("tsc --noEmit")).toBeNull();
  });

  it("passes within the ceiling", () => {
    expect(judgeTypecheckMemory({ diagnostics: diagnostics(1_700_000), typecheckScript: SCRIPT, baseline })).toEqual({ ok: true, messages: [] });
  });

  it("fails over the ceiling with a message naming who decides", () => {
    const verdict = judgeTypecheckMemory({ diagnostics: diagnostics(1_800_001), typecheckScript: SCRIPT, baseline });
    expect(verdict.ok).toBe(false);
    expect(verdict.messages.join("\n")).toMatch(/1800001K, above the recorded ceiling of 1800000K[\s\S]*operator/);
  });

  it("fails when the typecheck printed no figure", () => {
    for (const missing of [null, "", "Files: 1\n"]) {
      const verdict = judgeTypecheckMemory({ diagnostics: missing, typecheckScript: SCRIPT, baseline });
      expect(verdict.ok, String(missing)).toBe(false);
      expect(verdict.messages.join("\n")).toContain('No "Memory used" line');
    }
  });

  it("fails when the script states no heap limit", () => {
    const verdict = judgeTypecheckMemory({ diagnostics: diagnostics(1_000_000), typecheckScript: "tsc --noEmit", baseline });
    expect(verdict.ok).toBe(false);
    expect(verdict.messages.join("\n")).toContain("states no --max-old-space-size");
  });

  it("counts the headroom in tsc's K of 1000 bytes: 1,887,436 passes under a 2400 MiB limit, 1,887,437 fails", () => {
    const at = (ceilingKilobytes: number) => judgeTypecheckMemory({ diagnostics: diagnostics(1_000_000), typecheckScript: SCRIPT, baseline: { ...baseline, ceilingKilobytes } });
    expect(at(1_880_000)).toEqual({ ok: true, messages: [] });
    expect(at(1_887_436).ok).toBe(true);
    const over = at(1_887_437);
    expect(over.ok).toBe(false);
    expect(over.messages.join("\n")).toContain("at most 1887436K allowed");
  });

  it("fails when the ceiling leaves under 25% headroom", () => {
    const verdict = judgeTypecheckMemory({ diagnostics: diagnostics(1_000_000), typecheckScript: SCRIPT, baseline: { ...baseline, ceilingKilobytes: 1_900_000 } });
    expect(verdict.ok).toBe(false);
    expect(verdict.messages.join("\n")).toContain("less than 25% headroom");
  });
});

function run(args: string[]): Promise<{ status: number; output: string }> {
  const env = { ...process.env };
  for (const key of Object.keys(env)) if (key.startsWith("CI_")) delete env[key];
  delete env.CI;
  return new Promise((done, reject) => {
    const child = spawn(process.execPath, ["--import", "tsx", join(ROOT, "src", "cli", "validate-typecheck-memory.ts"), ...args], { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"], env });
    let output = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (text: string) => { output += text; });
    child.stderr.on("data", (text: string) => { output += text; });
    child.once("error", reject);
    child.once("close", (status) => done({ status: status ?? 1, output }));
  });
}

describe("validate-typecheck-memory, through the real CLI", () => {
  let dir: string;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "harvey-typecheck-memory-")); });
  afterEach(() => { rmSync(dir, { recursive: true, force: true }); });

  const files = (kb: number | null, ceiling: number) => {
    const diag = join(dir, "diagnostics.txt");
    if (kb !== null) writeFileSync(diag, diagnostics(kb));
    const base = join(dir, "baseline.json");
    writeFileSync(base, JSON.stringify({ ceilingKilobytes: ceiling, measured: "test" }));
    return ["--diagnostics", diag, "--baseline", base];
  };

  it("exits 0 within the ceiling and 1 over it", async () => {
    expect((await run(files(1_700_000, 1_800_000))).status).toBe(0);
    const over = await run(files(1_700_000, 1_600_000));
    expect(over.status).toBe(1);
    expect(over.output).toContain("above the recorded ceiling of 1600000K");
  });

  it("exits 1 when the diagnostics file is absent", async () => {
    const result = await run(files(null, 1_800_000));
    expect(result.status).toBe(1);
    expect(result.output).toContain('No "Memory used" line');
  });

  it("exits 2, not a raw stack, when the diagnostics path is unreadable", async () => {
    const [, , ...rest] = files(1_700_000, 1_800_000);
    const result = await run(["--diagnostics", dir, ...rest]);
    expect(result.status).toBe(2);
    expect(result.output).toContain("typecheck-memory: cannot read");
  });

  it("holds the repository's own recorded files to the same rule", () => {
    const recorded = JSON.parse(readFileSync(join(ROOT, "typecheck-memory.baseline.json"), "utf8")) as TypecheckMemoryBaseline;
    const script = (JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { scripts: Record<string, string> }).scripts.typecheck;
    expect(judgeTypecheckMemory({ diagnostics: diagnostics(recorded.ceilingKilobytes), typecheckScript: script, baseline: recorded })).toEqual({ ok: true, messages: [] });
  });
});
