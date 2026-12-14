import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { baselineJson, parseBaseline, planUpdate, type CoverageBaseline, type CoverageReceiptV1, type ReceiptFile } from "../coverage-ratchet.js";

// GitLab #1121, round 2. CI never runs `update`, so the library tests alone leave the shipping line
// (the refusal branch and the exit codes an operator's re-baseline depends on) unguarded. This drives
// the real CLI on a temp copy of a baseline with a synthetic receipt: no reason refuses with exit 1 and
// leaves the baseline byte-identical; a reason writes it and records what was accepted.

const ROOT = join(import.meta.dirname, "..", "..");
const CLI = join(ROOT, "src", "cli", "coverage-ratchet.ts");

const row = (covered: number, total: number): ReceiptFile => ({
  blob: `blob-${total}`,
  statements: { covered, total },
  branches: { covered: 0, total: 0 },
  functions: { covered: covered > 0 ? 1 : 0, total: 1 },
  lines: { covered, total },
});

function receipt(files: Record<string, ReceiptFile>, platform: string): CoverageReceiptV1 {
  const sum = (m: "statements" | "branches" | "functions" | "lines") => Object.values(files).reduce((t, f) => ({ covered: t.covered + f[m].covered, total: t.total + f[m].total }), { covered: 0, total: 0 });
  return {
    schema: "harvey.coverage-receipt",
    version: 1,
    consumer: "light",
    components: ["light"],
    head: "h1",
    platform,
    tools: { node: "v24", vitest: "3.2.7", provider: "3.2.7" },
    configDigest: "sha256:cfg",
    censusDigest: "sha256:census",
    tests: { files: ["src/a.test.ts"], digest: "sha256:t", total: 3, passed: 3, failed: 0 },
    rawInputs: [],
    sourceMaps: "provider-remapped",
    totals: { statements: sum("statements"), branches: sum("branches"), functions: sum("functions"), lines: sum("lines") },
    files,
  };
}

function run(args: string[]): Promise<{ status: number; output: string }> {
  const env = { ...process.env };
  for (const key of Object.keys(env)) if (key.startsWith("CI_")) delete env[key];
  delete env.CI;
  return new Promise((done, reject) => {
    const child = spawn(process.execPath, ["--import", "tsx", CLI, ...args], { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"], env });
    let output = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (text: string) => { output += text; });
    child.stderr.on("data", (text: string) => { output += text; });
    child.once("error", reject);
    child.once("close", (status) => done({ status: status ?? 1, output }));
  });
}

describe("coverage-ratchet update, through the real CLI", () => {
  let dir: string;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "coverage-ratchet-cli-")); });
  afterEach(() => { rmSync(dir, { recursive: true, force: true }); });

  // The verifier's reproduction on MR !151: a re-baseline on another platform, a new production file
  // nothing executes, and a gain elsewhere that keeps the aggregate whole.
  it("refuses an identity-change update that hides a new uncovered file, and records it when a reason is given", async () => {
    const before = receipt({ "src/a.ts": row(50, 100), "src/b.ts": row(10, 100) }, "linux-x64");
    const first = planUpdate(before, { version: 1, generator: "test", controlPlane: {}, consumers: {} }, () => true, undefined, "test");
    if (!("baseline" in first)) throw new Error(first.refused.join("\n"));
    const baselinePath = join(dir, "coverage.baseline.json");
    const baselineText = baselineJson(first.baseline);
    writeFileSync(baselinePath, baselineText);
    const receiptPath = join(dir, "receipt.json");
    writeFileSync(receiptPath, JSON.stringify(receipt({ "src/a.ts": row(50, 100), "src/b.ts": row(30, 100), "src/zz-new.ts": row(0, 5) }, "linux-arm64")));
    const args = ["update", "--consumer", "light", "--baseline", baselinePath, "--receipt", receiptPath];

    const refused = await run(args);
    expect(refused.status, refused.output).toBe(1);
    expect(refused.output).toContain("would accept: new uncovered production file src/zz-new.ts: 5 statements, none executed by light");
    expect(refused.output).toContain("refusing to update");
    expect(readFileSync(baselinePath, "utf8")).toBe(baselineText);

    const accepted = await run([...args, "--accept-regressions", "re-baseline on the CI platform"]);
    expect(accepted.status, accepted.output).toBe(0);
    expect(accepted.output).toContain("added: src/zz-new.ts");
    const written = parseBaseline(readFileSync(baselinePath, "utf8")) as CoverageBaseline;
    expect(written.lastUpdate?.reason).toBe("re-baseline on the CI platform");
    expect(written.lastUpdate?.acceptedRegressions).toContain("new uncovered production file src/zz-new.ts: 5 statements, none executed by light");
    expect(written.consumers.light?.platform).toBe("linux-arm64");
    expect(written.consumers.light?.files["src/zz-new.ts"]?.statements).toEqual({ covered: 0, total: 5 });
  });

  it("says the ratchet was not evaluated, with exit 2, when the run left no receipt", async () => {
    const missing = join(dir, "no-receipt.json");
    const result = await run(["check", "--consumer", "light", "--baseline", join(dir, "coverage.baseline.json"), "--receipt", missing]);
    expect(result.status, result.output).toBe(2);
    expect(result.output).toContain(`coverage ratchet: NOT EVALUATED: no light receipt at ${missing}`);
    expect(result.output).toContain("not a coverage regression");
  });
});
