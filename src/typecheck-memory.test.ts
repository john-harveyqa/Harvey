import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { describeTypecheckMemory, discoverTypecheckParts, judgeTypecheckMemory, parseHeapLimitMegabytes, parseMemoryUsedKilobytes, type TypecheckMemoryBaseline } from "./typecheck-memory.js";

// GitLab #2053, #2061. The check must fail on any part's figure over the ceiling, on any part's
// missing figure, on no parts at all, and on a ceiling that leaves less than 25% headroom, and pass
// otherwise; the CLI test drives the real exit codes and the repository's own recorded files.

const ROOT = join(import.meta.dirname, "..");
const TSC = "node --max-old-space-size=2400 node_modules/typescript/bin/tsc";
const SCRIPT = `#!/usr/bin/env bash\n# runs ${TSC} per part\nfor part in a b; do\n  ${TSC} -p "tsconfig.part-$part.json" --extendedDiagnostics > out\n  ${TSC} -p "tsconfig.part-$part.json"\ndone\n`;
const PARTS = ["source", "tests-nested", "tests-top"];
const baseline: TypecheckMemoryBaseline = { ceilingKilobytes: 1_800_000, measured: "test" };
const diagnostics = (kb: number): string => `Files:  2146\nMemory used:               ${kb}K\nCheck time:  9.30s\n`;
const all = (kb: number): Record<string, string | null> => Object.fromEntries(PARTS.map((part) => [part, diagnostics(kb)]));
const judge = (saved: Record<string, string | null>, overrides: Partial<Parameters<typeof judgeTypecheckMemory>[0]> = {}) =>
  judgeTypecheckMemory({ parts: PARTS, diagnostics: saved, partsScript: SCRIPT, baseline, ...overrides });

describe("typecheck memory verdict", () => {
  it("parses the figure and the limit", () => {
    expect(parseMemoryUsedKilobytes(diagnostics(1729441))).toBe(1729441);
    expect(parseMemoryUsedKilobytes("Files: 1\n")).toBeNull();
    expect(parseHeapLimitMegabytes(SCRIPT)).toBe(2400);
    expect(parseHeapLimitMegabytes("tsc --noEmit")).toBeNull();
  });

  it("needs the same limit on every tsc the parts script runs", () => {
    expect(parseHeapLimitMegabytes(SCRIPT.replace(`${TSC} -p "tsconfig.part-$part.json"\n`, 'node node_modules/typescript/bin/tsc -p "tsconfig.part-$part.json"\n'))).toBeNull();
    expect(parseHeapLimitMegabytes(SCRIPT.replace(`${TSC} -p "tsconfig.part-$part.json"\n`, `${TSC.replace("2400", "4096")} -p "tsconfig.part-$part.json"\n`))).toBeNull();
    expect(parseHeapLimitMegabytes("#!/usr/bin/env bash\n# no tsc here\n")).toBeNull();
  });

  it("passes when every part is within the ceiling, and reports each figure and the largest", () => {
    const verdict = judge({ source: diagnostics(900_000), "tests-top": diagnostics(700_000), "tests-nested": diagnostics(720_000) });
    expect(verdict).toMatchObject({ ok: true, messages: [], largest: { part: "source", kilobytes: 900_000 } });
    expect(describeTypecheckMemory(verdict, baseline)).toBe("typecheck-memory: source 900000K, tests-nested 720000K, tests-top 700000K; largest 900000K (source), 50.0% under the ceiling of 1800000K (GitLab #2053, #2061).");
  });

  it("fails when one part is over the ceiling while the others are under, naming that part and who decides", () => {
    const verdict = judge({ source: diagnostics(900_000), "tests-top": diagnostics(1_800_001), "tests-nested": diagnostics(720_000) });
    expect(verdict.ok).toBe(false);
    expect(verdict.messages).toHaveLength(1);
    expect(verdict.messages[0]).toMatch(/part "tests-top" used 1800001K, above the recorded ceiling of 1800000K[\s\S]*operator/);
    expect(describeTypecheckMemory(verdict, baseline)).toContain("largest 1800001K (tests-top), 0.0% over the ceiling");
  });

  it("fails when any one part printed no figure, whatever the others say", () => {
    for (const missing of [null, "", "Files: 1\n"]) {
      for (const part of PARTS) {
        const verdict = judge({ ...all(500_000), [part]: missing });
        expect(verdict.ok, `${part}: ${String(missing)}`).toBe(false);
        expect(verdict.messages.join("\n")).toContain(`part "${part}" has no "Memory used" figure`);
        expect(verdict.figures).not.toHaveProperty(part);
      }
    }
    expect(judge({ source: diagnostics(500_000) }).messages.join("\n")).toMatch(/"tests-nested" has no[\s\S]*"tests-top" has no/);
  });

  it("fails when no part exists, and when a figure belongs to a part with no config", () => {
    expect(judge({}, { parts: [] })).toMatchObject({ ok: false, largest: null });
    expect(judge({}, { parts: [] }).messages.join("\n")).toContain("No tsconfig.part-<name>.json was found");
    const stray = judge({ ...all(500_000), retired: diagnostics(500_000) });
    expect(stray.ok).toBe(false);
    expect(stray.messages.join("\n")).toContain('part "retired", which has no tsconfig.part-retired.json');
  });

  it("fails when the parts script states no heap limit", () => {
    const verdict = judge(all(1_000_000), { partsScript: "node node_modules/typescript/bin/tsc -p tsconfig.part-source.json" });
    expect(verdict.ok).toBe(false);
    expect(verdict.messages.join("\n")).toContain("does not state one --max-old-space-size");
  });

  it("counts the headroom in tsc's K of 1000 bytes: 1,887,436 passes under a 2400 MiB limit, 1,887,437 fails", () => {
    const at = (ceilingKilobytes: number) => judge(all(1_000_000), { baseline: { ...baseline, ceilingKilobytes } });
    expect(at(1_880_000).ok).toBe(true);
    expect(at(1_887_436).ok).toBe(true);
    const over = at(1_887_437);
    expect(over.ok).toBe(false);
    expect(over.messages.join("\n")).toContain("at most 1887436K allowed");
  });

  it("fails when the ceiling leaves under 25% headroom", () => {
    const verdict = judge(all(1_000_000), { baseline: { ...baseline, ceilingKilobytes: 1_900_000 } });
    expect(verdict.ok).toBe(false);
    expect(verdict.messages.join("\n")).toContain("less than 25% headroom");
  });

  it("discovers parts from the tsconfig.part-<name>.json files only", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-typecheck-parts-"));
    try {
      for (const name of ["tsconfig.json", "tsconfig.part-b.json", "tsconfig.part-a.json", "tsconfig.parts.json", "xtsconfig.part-c.json"]) writeFileSync(join(dir, name), "{}");
      expect(discoverTypecheckParts(dir)).toEqual(["a", "b"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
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

  const files = (figures: Record<string, number | null>, ceiling: number) => {
    const root = join(dir, "root");
    const diag = join(dir, "diagnostics");
    mkdirSync(root, { recursive: true });
    mkdirSync(diag, { recursive: true });
    for (const [part, kb] of Object.entries(figures)) {
      writeFileSync(join(root, `tsconfig.part-${part}.json`), "{}");
      if (kb !== null) writeFileSync(join(diag, `${part}.txt`), diagnostics(kb));
    }
    const base = join(dir, "baseline.json");
    writeFileSync(base, JSON.stringify({ ceilingKilobytes: ceiling, measured: "test" }));
    const script = join(dir, "parts.sh");
    writeFileSync(script, SCRIPT);
    return ["--root", root, "--diagnostics", diag, "--baseline", base, "--parts-script", script];
  };

  it("exits 0 with every part within the ceiling, printing each figure and the largest", async () => {
    const ok = await run(files({ source: 900_000, "tests-top": 700_000 }, 1_800_000));
    expect(ok.status).toBe(0);
    expect(ok.output).toContain("typecheck-memory: source 900000K, tests-top 700000K; largest 900000K (source), 50.0% under the ceiling of 1800000K");
  });

  it("exits 1 when one part is over the ceiling", async () => {
    const over = await run(files({ source: 900_000, "tests-top": 1_700_000 }, 1_600_000));
    expect(over.status).toBe(1);
    expect(over.output).toContain('part "tests-top" used 1700000K, above the recorded ceiling of 1600000K');
  });

  it("exits 1 when one part's diagnostics file is absent", async () => {
    const result = await run(files({ source: 900_000, "tests-top": null }, 1_800_000));
    expect(result.status).toBe(1);
    expect(result.output).toContain('part "tests-top" has no "Memory used" figure (its diagnostics file is absent)');
  });

  it("exits 2, not a raw stack, when the diagnostics path is unreadable", async () => {
    const args = files({ source: 900_000 }, 1_800_000);
    const notADirectory = join(dir, "baseline.json");
    args[args.indexOf("--diagnostics") + 1] = notADirectory;
    const result = await run(args);
    expect(result.status).toBe(2);
    expect(result.output).toContain("typecheck-memory: cannot read");
  });

  it("holds the repository's own recorded files to the same rule", () => {
    const recorded = JSON.parse(readFileSync(join(ROOT, "typecheck-memory.baseline.json"), "utf8")) as TypecheckMemoryBaseline;
    const script = readFileSync(join(ROOT, "tools", "typecheck-parts.sh"), "utf8");
    const parts = discoverTypecheckParts(ROOT);
    expect(parts.length).toBeGreaterThan(1);
    const saved = Object.fromEntries(parts.map((part) => [part, diagnostics(recorded.ceilingKilobytes)]));
    expect(judgeTypecheckMemory({ parts, diagnostics: saved, partsScript: script, baseline: recorded })).toMatchObject({ ok: true, messages: [] });
  });
});
