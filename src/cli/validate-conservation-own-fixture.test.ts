// GitLab#4037, the wiring: the real CLI on its default target hands the M3 child the reviewed repository, and a seeded
// control over a gate that already fails exits 2, not the 1 the control expects. `pnpm` is a stand-in that records what
// M3's launch would see and fails every probe, so no mechanical binary is needed. From a linked worktree the same run
// must instead stop before any probe and name the cause.

import { spawn } from "node:child_process";
import { chmodSync, lstatSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

describe("validate-conservation on its default target (GitLab#4037)", () => {
  it("gives M3 the checkout's history and refuses to count a seeded control on a gate that fails without the seed", async () => {
    const shim = mkdtempSync(join(tmpdir(), "harvey-conservation-own-"));
    const record = join(shim, "m3-env");
    try {
      writeFileSync(join(shim, "pnpm"), `#!/bin/sh\ncase "$*" in *hotspot-scan.ts*) printf '%s' "$HARVEY_REVIEWED_REPOSITORY" > '${record}';; esac\nexit 1\n`);
      chmodSync(join(shim, "pnpm"), 0o755);
      const env: NodeJS.ProcessEnv = { ...process.env, PATH: `${shim}:${process.env.PATH ?? ""}` };
      delete env.HARVEY_REVIEWED_REPOSITORY;
      const { code, output } = await new Promise<{ code: number | null; output: string }>((done, fail) => {
        const child = spawn(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src", "cli", "validate-conservation.ts"), "--seed-loss", "M7"], { cwd: REPO_ROOT, stdio: ["ignore", "pipe", "pipe"], env });
        let text = "";
        for (const stream of [child.stdout, child.stderr]) stream.setEncoding("utf8").on("data", (chunk: string) => (text += chunk));
        child.on("error", fail);
        child.on("close", (status) => done({ code: status, output: text }));
      });

      expect(code, output).toBe(2);
      if (lstatSync(join(REPO_ROOT, ".git")).isDirectory()) {
        expect(readFileSync(record, "utf8")).toBe(realpathSync.native(REPO_ROOT));
        expect(output).toContain("GATE NOT RUN — the gate fails without the seed");
        expect(output).not.toContain("SEEDED LOSS");
      } else {
        expect(output).toMatch(/GATE NOT RUN — .*linked worktree/);
      }
    } finally {
      rmSync(shim, { recursive: true, force: true });
    }
  });
});
