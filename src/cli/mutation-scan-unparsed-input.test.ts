import { spawn } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";

// GitLab#3712: a JSON parser's message quotes the file it failed on, so M8's reasons say only that the file is not JSON.
// Each case drives the real CLI; none needs Stryker or vitest installed.
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "mutation-scan.ts");
const MARKER = "zq-walrus";
const BROKEN = `${MARKER} = 1`;

vi.setConfig({ testTimeout: 30_000 });

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function repo(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-m8-unparsed-"));
  dirs.push(dir);
  const base = {
    "package.json": JSON.stringify({ name: "fixture", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }),
    "src/add.ts": "export function add(a, b) {\n  return a + b;\n}\n",
    "src/add.test.ts": `import { it, expect } from "vitest";\nimport { add } from "./add";\nit("adds", () => { expect(add(1, 2)).toBe(3); });\n`,
  };
  for (const [path, text] of Object.entries({ ...base, ...files })) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return dir;
}

function stand(dir: string, name: string, body: string): void {
  const binary = join(dir, "node_modules", ".bin", name);
  mkdirSync(dirname(binary), { recursive: true });
  writeFileSync(binary, `#!/usr/bin/env node\nconst fs = require("node:fs"), path = require("node:path");\n${body}\n`);
  chmodSync(binary, 0o755);
}

/** Awaited, so the vitest worker stays responsive (#1134). */
function scan(target: string, extraArgs: string[] = []): Promise<{ status: number | null; out: string }> {
  const out = join(target, "m8-out.json");
  return new Promise((done, failed) => {
    const child = spawn(process.execPath, ["--import", "tsx", CLI, target, ...extraArgs, "--out", out], {
      cwd: REPO_ROOT,
      stdio: "ignore",
      // The stand-ins are not sandbox tests; PATH holds node and no Stryker.
      env: { ...process.env, PATH: `${dirname(process.execPath)}:/usr/bin:/bin`, HARVEY_CLIENT_SANDBOX: "unavailable" },
    });
    child.on("error", failed);
    child.on("close", (status) => done({ status, out: readFileSync(out, "utf8") }));
  });
}

const note = (out: string): string => (JSON.parse(out) as { moduleRecord: { note: string } }).moduleRecord.note;

describe("M8 reasons for a file that does not parse", () => {
  it("says a malformed Stryker config is not JSON without quoting it", async () => {
    const { status, out } = await scan(repo({ "stryker.config.json": BROKEN }));
    expect(status).toBe(0);
    expect(note(out)).toContain("stryker.config.json could not be parsed as JSON — so Stryker's sandbox parent");
    expect(out).not.toContain(MARKER);
  });

  it.skipIf(process.getuid?.() === 0)("names the read error for a Stryker config it could not read", async () => {
    const target = repo({ "stryker.config.json": "{}" });
    chmodSync(join(target, "stryker.config.json"), 0);
    const { status, out } = await scan(target);
    expect(status).toBe(0);
    expect(note(out)).toContain("stryker.config.json could not be parsed as JSON (EACCES: permission denied, open '<target>/stryker.config.json')");
  });

  it("says a malformed Stryker config could not be patched for TypeScript 7 without quoting it", async () => {
    const target = repo({ "stryker.config.json": BROKEN, "node_modules/typescript/package.json": JSON.stringify({ name: "typescript", version: "7.0.0" }) });
    const { status, out } = await scan(target);
    expect(status).toBe(0);
    expect(note(out)).toContain("could not be read to patch around it (not valid JSON)");
    expect(out).not.toContain(MARKER);
  });

  it("says a malformed coverage summary is not valid JSON without quoting it", async () => {
    const mutant = { id: "1", mutatorName: "ArithmeticOperator", status: "Killed", location: { start: { line: 2, column: 10 }, end: { line: 2, column: 15 } } };
    const target = repo({ "mutation-report.json": JSON.stringify({ schemaVersion: "1", files: { "src/add.ts": { mutants: [mutant] } } }) });
    stand(target, "vitest", `const dir = process.argv.find((a) => a.includes("Directory=")).split("=")[1];\nfs.mkdirSync(dir, { recursive: true });\nfs.writeFileSync(path.join(dir, "coverage-summary.json"), ${JSON.stringify(BROKEN)});`);
    const { status, out } = await scan(target, ["--report", join(target, "mutation-report.json")]);
    expect(status).toBe(0);
    expect((JSON.parse(out) as { lineCoverage: unknown }).lineCoverage).toEqual({ status: "partial", reason: expect.stringContaining("could not parse the coverage tool's summary (coverage-summary.json): not valid JSON") });
    expect(out).not.toContain(MARKER);
  });

  it("says a malformed native Vitest result is not valid JSON without quoting it", async () => {
    const survivor = {
      schemaVersion: "1",
      config: { testRunner: "vitest" },
      testFiles: { "src/add.test.ts": { tests: [{ id: "t1", name: "adds" }] } },
      files: { "src/add.ts": { mutants: [{ id: "1", mutatorName: "ArithmeticOperator", replacement: "a - b", status: "Survived", testsCompleted: 0, coveredBy: ["t1"], location: { start: { line: 2, column: 10 }, end: { line: 2, column: 15 } } }] } },
    };
    const target = repo({ "stryker.config.json": JSON.stringify({ testRunner: "vitest", mutate: ["src/add.ts"] }) });
    stand(target, "stryker", `const cfg = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));\nfs.mkdirSync(path.dirname(cfg.jsonReporter.fileName), { recursive: true });\nfs.writeFileSync(cfg.jsonReporter.fileName, ${JSON.stringify(JSON.stringify(survivor))});`);
    stand(target, "vitest", `const output = process.argv.find((a) => a.startsWith("--outputFile="));\nif (output) fs.writeFileSync(output.slice("--outputFile=".length), ${JSON.stringify(BROKEN)});\nprocess.exit(1);`);
    const { status, out } = await scan(target);
    expect(status).toBe(0);
    expect(out).toContain("native Vitest result could not be parsed: not valid JSON");
    expect(out).not.toContain(MARKER);
  });
});
