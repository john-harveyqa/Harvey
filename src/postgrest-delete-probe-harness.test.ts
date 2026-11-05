import { spawnSync } from "node:child_process";
import { appendFileSync, copyFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

// GitLab #1728. validate-reasons reads every non-zero exit other than 127 as "the reason holds", and
// Node's crash code is 1, so each harness failure that is not a genuine probe result must exit 127.
const tools = new URL("../tools/", import.meta.url).pathname;
const work = mkdtempSync(join(tmpdir(), "delprobe-test-"));
afterAll(() => rmSync(work, { recursive: true, force: true }));

// A daemon address nothing listens on: the probe arms never run, so this needs no Docker.
const noDocker = { ...process.env, DOCKER_HOST: "unix:///nonexistent.sock" };
const node = (script: string, args: string[] = []) =>
  spawnSync(process.execPath, [script, ...args], { encoding: "utf8", env: noDocker, timeout: 30_000 });

describe("postgrest-delete-probe launcher and harness exit codes", () => {
  it("exits 127 when the harness has a syntax error", () => {
    for (const f of ["postgrest-delete-probe.mjs", "postgrest-delete-probe-harness.mjs"]) copyFileSync(join(tools, f), join(work, f));
    appendFileSync(join(work, "postgrest-delete-probe-harness.mjs"), "\nconst = ;\n");
    const r = node(join(work, "postgrest-delete-probe.mjs"));
    expect(r.status).toBe(127);
    expect(r.stderr).toContain("failed to load");
  });

  it("exits 127 when --out is unwritable, even with the stack down", () => {
    const blocker = join(work, "not-a-dir");
    writeFileSync(blocker, "");
    const r = node(join(tools, "postgrest-delete-probe.mjs"), ["--out", join(blocker, "sub")]);
    expect(r.status).toBe(127);
    expect(r.stdout).toContain('"notChecked": true');
  });

  it("exits 127 with an integrity digest when Docker is unreachable", () => {
    const r = node(join(tools, "postgrest-delete-probe.mjs"));
    expect(r.status).toBe(127);
    expect(JSON.parse(r.stdout)).toMatchObject({ notChecked: true, digest: expect.stringMatching(/^[0-9a-f]{64}$/) });
  });
});
