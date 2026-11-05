import { spawn } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

const scratches: string[] = [];
afterEach(() => { for (const s of scratches.splice(0)) rmSync(s, { recursive: true, force: true }); });

// #1535: the policy child's git calls used to carry a wall-clock `timeout: 8_000`. A git call that
// merely waits (no CPU: a starved host, a slow filesystem) for longer than that was killed and the
// observation refused. The parent bounds the child by CPU progress, so the child must not add a wall bound.
describe("verified-source-policy git calls under starvation (#1535)", () => {
  it("does not refuse when one git call takes longer than the former 8 s wall timeout without using CPU", async () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-vsp-")));
    scratches.push(root);
    const repo = join(root, "repo"), bin = join(root, "bin"), marker = join(root, "slept");
    mkdirSync(repo); mkdirSync(bin);
    writeFileSync(join(repo, "a.ts"), "export const a = 1;\n");
    const realGit = "/usr/bin/git";
    writeFileSync(join(bin, "git"), `#!/bin/sh\nif [ ! -e "${marker}" ]; then : > "${marker}"; sleep 9; fi\nexec ${realGit} "$@"\n`);
    chmodSync(join(bin, "git"), 0o755);
    const init = spawn(realGit, ["-C", repo, "init", "-q"]);
    await new Promise((resolve) => init.on("close", resolve));
    const add = spawn(realGit, ["-C", repo, "add", "a.ts"]);
    await new Promise((resolve) => add.on("close", resolve));

    const child = spawn(process.execPath, ["--import", pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href,
      fileURLToPath(new URL("./verified-source-policy.ts", import.meta.url))], {
      cwd: fileURLToPath(new URL("../../", import.meta.url)),
      env: { PATH: `${bin}:/usr/bin:/bin`, TSX_DISABLE_CACHE: "1", LC_ALL: "C" },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    child.stdout.on("data", (chunk: Buffer) => { stdout += chunk.toString("utf8"); });
    child.stdin.end(JSON.stringify({ schemaVersion: 1, sourceRoot: repo, limits: {} }));
    await new Promise((resolve) => child.on("close", resolve));
    const result = JSON.parse(stdout.trim().split("\n").pop()!) as { status: string; reason?: string };
    expect(result).toMatchObject({ status: "observed" });
  }, 90_000);
});
