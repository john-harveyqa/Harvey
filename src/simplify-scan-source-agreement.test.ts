import { execFile, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { buildPassArtifact, writePassArtifact } from "./audit-pass-artifact.js";
import { runAudit, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { readPacketOmissions } from "./simplify-scan.js";

// GitLab #3876: the review packet holds every source file the free M6 indicator layer examines. Both CLIs are the real ones.
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const roots: string[] = [];
afterEach(() => {
  for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true });
});
const temporary = (): string => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m6-agreement-")));
  roots.push(dir);
  return dir;
};
function tree(files: Record<string, string>): string {
  const repo = temporary();
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  }
  return repo;
}
const source = (name: string): string => `export const ${name} = 1;\n`;
const headings = (packet: string): string[] => [...packet.matchAll(/^### (?:\[hotspot #\d+\] )?(.+\.(?:[cm]?[jt]s|[jt]sx))$/gm)].map((match) => match[1]!).sort();
// Asynchronous, so the worker's event loop is not held while a CLI runs.
const tsx = (argv: string[]) => new Promise<{ status: number; stdout: string; stderr: string }>((done) => {
  execFile("node_modules/.bin/tsx", argv, { cwd: REPO_ROOT, maxBuffer: 1 << 26 }, (error, stdout, stderr) => done({ status: error ? 1 : 0, stdout, stderr }));
});

async function packetOf(repo: string): Promise<{ files: string[]; sidecar: string }> {
  const out = join(temporary(), "packet.md");
  const run = await tsx(["src/cli/simplify-scan.ts", repo, "--out", out]);
  expect(run.status, run.stderr).toBe(0);
  return { files: headings(readFileSync(out, "utf8")), sidecar: `${out}.omissions.json` };
}

describe("the M6 packet holds the source the indicator layer examines (GitLab #3876)", () => {
  const PACKAGE = `${JSON.stringify({ name: "fixture", version: "1.0.0" })}\n`;
  const EXAMINED = ["build/z.ts", "coverage/v.ts", "dist/w.mjs", "src/a.ts", "src/b.ts", "src/c.cjs", "src/d.mts", "src/e.cts", "src/user.spec.helpers.ts"];

  it("a recorded verdict at run-audit covers every product file the indicator layer counted", async () => {
    const repo = tree({ "package.json": PACKAGE, ...Object.fromEntries(EXAMINED.map((path, i) => [path, source(`v${i}`)])), "src/a.test.cts": source("t") });
    const { files, sidecar } = await packetOf(repo);

    const artifactsDir = temporary();
    writePassArtifact(artifactsDir, buildPassArtifact({ module: "M6", target: repo, pass: "verdict", generatedAt: new Date().toISOString(), findings: [], packetOmissions: readPacketOmissions(sidecar, repo) }));
    let indicatorOutput = "";
    const context: RunContext = {
      targetDir: repo, env: { connected: false, dynamic: false, llm: true }, captureDir: temporary(), artifactsDir,
      exists: existsSync, readFindings: () => [],
      readArtifact: (path) => (existsSync(path) ? (JSON.parse(readFileSync(path, "utf8")) as unknown) : undefined),
      exec: async (_command, argv) => {
        expect(argv[0]).toBe("detect-static");
        const run = await tsx(["src/cli/static-detect.ts", ...argv.slice(1)]);
        indicatorOutput = run.stdout;
        return { ok: run.status === 0, output: run.stdout };
      },
    };
    const only = AUDIT_RUNNERS.map((runner) => runner.module === "M6" ? runner : { module: runner.module, producers: [], run: () => ({ status: "ran" as const, detail: "stand-in" }) });
    const row = (await runAudit(only, context)).recorded.find((entry) => entry.module === "M6");
    expect(indicatorOutput).toContain(`(${EXAMINED.length} product source,`);
    expect(readPacketOmissions(sidecar, repo).scope).toEqual({ packaged: EXAMINED.length, total: EXAMINED.length });
    expect(row?.status).toBe("ran");
    expect(files).toEqual(EXAMINED);
  });

  it("leaves out of a build folder what the indicator layer does not read: configured output and generated files", async () => {
    const minified = `export const m="${"x".repeat(5000)}";\n`;
    const repo = tree({
      "package.json": `${JSON.stringify({ name: "fixture", version: "1.0.0", devDependencies: { vite: "5.0.0" } })}\n`,
      "src/a.ts": source("a"), "dist/bundled.js": source("bundled"), "build/z.ts": source("z"), "build/vendor.min.js": source("min"), "build/chunk.js": minified,
    });
    expect((await packetOf(repo)).files).toEqual(["build/z.ts", "src/a.ts"]);
  });

  it("in a git work tree takes only the tracked files of a build folder", async () => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "src/new.cjs": source("untracked"), "build/z.ts": source("z"), "build/out.js": source("out"), ".next/server/page.js": source("page") });
    for (const argv of [["init", "-q"], ["update-index", "--add", "package.json", "src/a.ts", "build/z.ts"]]) expect(spawnSync("git", argv, { cwd: repo }).status).toBe(0);
    expect((await packetOf(repo)).files).toEqual(["build/z.ts", "src/a.ts", "src/new.cjs"]);
  });
});
