import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { readNamesSafe } from "./fs-walk.js";

// GitLab #1700: run-audit and validate-conservation left their capture directories behind.
describe("mkdtempRemovedOnExit", () => {
  let home: string | undefined;
  afterEach(() => { if (home) rmSync(home, { recursive: true, force: true }); home = undefined; });

  const helper = join(import.meta.dirname, "capture-dir.ts");
  const root = join(import.meta.dirname, "..");
  const childArgs = (body: string): string[] => ["--import", "tsx", "--input-type=module", "-e",
    `import { mkdtempRemovedOnExit } from ${JSON.stringify(helper)}; const dir = mkdtempRemovedOnExit("harvey-leak-probe-"); console.log(dir); ${body}`];
  const leftovers = (): string[] => readNamesSafe(home!).filter((name) => name.startsWith("harvey-leak-probe-"));

  it.each([0, 3])("a real process leaves nothing behind when it exits with code %i, process.exit included", (code) => {
    home = mkdtempSync(join(tmpdir(), "harvey-capture-dir-home-"));
    const result = spawnSync(process.execPath, childArgs(`process.exit(${code});`), { cwd: root, env: { ...process.env, TMPDIR: home }, encoding: "utf8" });
    expect(result.status).toBe(code);
    expect(result.stdout).toContain("harvey-leak-probe-");
    expect(leftovers()).toEqual([]);
  });

  it.each(["SIGTERM", "SIGINT", "SIGHUP"] as const)("a real process leaves nothing behind when it receives %s, and still dies of that signal", async (signal) => {
    home = mkdtempSync(join(tmpdir(), "harvey-capture-dir-home-"));
    const child = spawn(process.execPath, childArgs("setInterval(() => {}, 1000);"), { cwd: root, env: { ...process.env, TMPDIR: home }, stdio: ["ignore", "pipe", "inherit"] });
    let out = "";
    child.stdout.on("data", (chunk: Buffer) => { out += chunk.toString(); });
    const deadline = Date.now() + 30_000;
    while (!out.includes("\n")) {
      if (Date.now() > deadline) { child.kill("SIGKILL"); throw new Error("child never printed its capture directory within 30 s"); }
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    const dir = out.trim();
    expect(existsSync(dir)).toBe(true);
    child.kill(signal);
    const [code, died] = await once(child, "close") as [number | null, NodeJS.Signals | null];
    // A process that dies of SIGTERM reports status 143 (128 + 15) to a shell; Node reports it as the signal.
    expect({ code, died }).toEqual({ code: null, died: signal });
    expect(existsSync(dir)).toBe(false);
    expect(leftovers()).toEqual([]);
  });
});
